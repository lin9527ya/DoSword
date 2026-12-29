import { sanitizeUntrusted } from "../lib/untrusted";

/**
 * 不可信目标回显的展示组件：纯文本转义 + `TARGET DATA` 徽标。
 * 绝不使用 dangerouslySetInnerHTML —— HTML 只会显示为字面文本。
 */
export function UntrustedText({
  text,
  className = "",
}: {
  text: string;
  className?: string;
}) {
  return (
    <span
      className={`untrusted-text ${className}`.trim()}
      data-trust="untrusted_target_data"
    >
      <span className="target-data-badge" title="来自被控端的不可信数据（已转义渲染）">
        TARGET DATA
      </span>
      <span className="untrusted-body">{sanitizeUntrusted(text)}</span>
    </span>
  );
}
