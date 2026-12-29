import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AiDrawer } from "./AiDrawer";

const client = {
  list: vi.fn().mockResolvedValue([
    {
      id: "apv-9",
      op: "memshell.inject",
      target: "http://target/x.php",
      summary: "kind=php_user_ini",
      paramsDigest: "digest",
      requestedAt: 1,
    },
  ]),
  resolve: vi.fn(),
};

describe("AiDrawer", () => {
  it("关闭时完全不渲染（0px 抽屉）", () => {
    const { container } = render(<AiDrawer open={false} onClose={() => {}} />);
    expect(container.firstChild).toBeNull();
    expect(screen.queryByLabelText("AI 协同")).toBeNull();
  });

  it("打开后切到待审批页并展示策略队列", async () => {
    render(<AiDrawer open onClose={() => {}} client={client} />);
    expect(screen.getByText(/纯手工协同模式/)).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "待审批" }));
    expect(await screen.findByText("memshell.inject")).toBeTruthy();
  });
});
