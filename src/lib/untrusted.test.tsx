import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { sanitizeUntrusted } from "./untrusted";
import { UntrustedText } from "../components/UntrustedText";

describe("sanitizeUntrusted", () => {
  it("剥离 ANSI CSI / OSC 与单字符 ESC 序列", () => {
    const input = "\u001b[31mred\u001b[0m \u001b]0;title\u0007ok \u001bMplain";
    expect(sanitizeUntrusted(input)).toBe("red ok plain");
  });

  it("去掉 C0 控制字符与零宽 / 双向混淆字符，保留换行与 Tab", () => {
    const input = "a\u0000b\u0007c\td\ne\u200b\u202e\ufefff\u00adg";
    expect(sanitizeUntrusted(input)).toBe("abc\td\nefg");
  });

  it("CRLF 归一为 LF", () => {
    expect(sanitizeUntrusted("a\r\nb\rc")).toBe("a\nb\nc");
  });
});

describe("UntrustedText", () => {
  it("HTML 以字面文本渲染，不生成元素也不执行事件", () => {
    const payload = '<img src=x onerror="window.__pwned=1"><script>alert(1)</script>';
    const { container } = render(<UntrustedText text={payload} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText(payload)).toBeTruthy();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it("显示 TARGET DATA 徽标并剥离 ANSI 序列", () => {
    const { container } = render(
      <UntrustedText text={"\u001b[31m/tmp/\u001b[2Jevil.php"} />,
    );
    expect(container.querySelector(".target-data-badge")?.textContent).toBe("TARGET DATA");
    expect(container.querySelector(".untrusted-body")?.textContent).toBe("/tmp/evil.php");
    expect(container.textContent).not.toContain("\u001b");
  });
});
