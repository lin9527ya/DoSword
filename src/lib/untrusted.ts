// 不可信目标数据的文本净化（纯展示层防线）：
// - 去掉 ANSI 终端转义（CSI / OSC / 单字符 ESC），避免伪造颜色、清屏或覆盖界面；
// - 去掉 C0 控制字符（保留换行/Tab）与零宽/双向控制字符，避免视觉混淆；
// - 返回值永远是纯文本，由 React 文本节点渲染（不经过 innerHTML）。

/* eslint-disable no-control-regex */
const ANSI_PATTERN =
  /\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001b]*(?:\u0007|\u001b\\)|[@-Z\\-_])/g;
const CONTROL_PATTERN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const INVISIBLE_PATTERN = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;
/* eslint-enable no-control-regex */

export function sanitizeUntrusted(value: string): string {
  return value
    .replace(/\r\n?/g, "\n")
    .replace(ANSI_PATTERN, "")
    .replace(CONTROL_PATTERN, "")
    .replace(INVISIBLE_PATTERN, "");
}
