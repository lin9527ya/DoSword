import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApprovalInbox } from "./ApprovalInbox";
import type { PolicyApproval } from "../api";

function approval(overrides: Partial<PolicyApproval> = {}): PolicyApproval {
  return {
    id: "apv-0001",
    op: "fs.write",
    target: "/var/www/<img src=x onerror=alert(1)>",
    summary: "\u001b[31mwrite\u001b[0m /etc/passwd",
    paramsDigest: "abcdef0123456789",
    requestedAt: 1,
    ...overrides,
  };
}

describe("ApprovalInbox", () => {
  it("列出待审批并用纯文本渲染不可信字段；批准后移出队列", async () => {
    const item = approval();
    const list = vi.fn().mockResolvedValue([item]);
    const resolve = vi.fn().mockResolvedValue(item);
    const onResolved = vi.fn();
    const { container } = render(
      <ApprovalInbox client={{ list, resolve }} onResolved={onResolved} cooldownMs={0} />,
    );

    expect(await screen.findByText("fs.write")).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).not.toContain("\u001b");
    expect(screen.getAllByText("TARGET DATA").length).toBeGreaterThan(0);

    fireEvent.click(screen.getByText("批准"));
    await waitFor(() => expect(resolve).toHaveBeenCalledWith("apv-0001", true));
    await waitFor(() => expect(screen.queryByText("fs.write")).toBeNull());
    expect(onResolved).toHaveBeenCalledTimes(1);
  });

  it("拒绝调用 resolve(id, false)", async () => {
    const item = approval({ id: "apv-2", op: "os.exec" });
    const resolve = vi.fn().mockResolvedValue(item);
    render(
      <ApprovalInbox
        client={{ list: vi.fn().mockResolvedValue([item]), resolve }}
        cooldownMs={0}
      />,
    );
    expect(await screen.findByText("os.exec")).toBeTruthy();
    fireEvent.click(screen.getByText("拒绝"));
    await waitFor(() => expect(resolve).toHaveBeenCalledWith("apv-2", false));
  });

  it("默认 300ms 冷静期内不提交，冷静期后才执行审批", async () => {
    const item = approval({ id: "apv-cool", op: "os.exec" });
    const resolve = vi.fn().mockResolvedValue(item);
    render(
      <ApprovalInbox
        client={{ list: vi.fn().mockResolvedValue([item]), resolve }}
      />,
    );
    expect(await screen.findByText("os.exec")).toBeTruthy();
    fireEvent.click(screen.getByText("批准"));
    expect(resolve).not.toHaveBeenCalled();
    expect(screen.getByRole("status").textContent).toContain("冷静期");
    expect((screen.getByText("批准") as HTMLButtonElement).disabled).toBe(true);
    await waitFor(() => expect(resolve).toHaveBeenCalledWith("apv-cool", true), {
      timeout: 1000,
    });
  });

  it("按 op 显示风险徽标并聚合批量风险", async () => {
    const list = vi.fn().mockResolvedValue([
      approval({ id: "a1", op: "os.exec" }),
      approval({ id: "a2", op: "fs.write" }),
      approval({ id: "a3", op: "fs.read" }),
    ]);
    const { container } = render(
      <ApprovalInbox client={{ list, resolve: vi.fn() }} cooldownMs={0} />,
    );
    await screen.findByText("os.exec");
    expect(screen.getByText("L3 高危")).toBeTruthy();
    expect(screen.getByText("L2 中风险")).toBeTruthy();
    expect(screen.getByText("L1 低风险")).toBeTruthy();
    expect(screen.getByTestId("approval-aggregate").textContent).toContain(
      "3 项 · 高危 1 · 中风险 1 · 低风险 1",
    );
    expect(container.querySelectorAll("[data-risk='high']").length).toBe(1);
    expect(container.querySelectorAll("[data-risk='medium']").length).toBe(1);
    expect(container.querySelectorAll("[data-risk='low']").length).toBe(1);
  });

  it("填写理由时随审批一起提交（Break-Glass 备案）", async () => {
    const item = approval({ id: "apv-bg" });
    const resolve = vi.fn().mockResolvedValue(item);
    render(
      <ApprovalInbox client={{ list: vi.fn().mockResolvedValue([item]), resolve }} cooldownMs={0} />,
    );
    expect(await screen.findByText("fs.write")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("审批理由-apv-bg"), {
      target: { value: "演练窗口授权" },
    });
    fireEvent.click(screen.getByText("批准"));
    await waitFor(() =>
      expect(resolve).toHaveBeenCalledWith("apv-bg", true, "演练窗口授权"),
    );
  });

  it("加载失败时显示错误而不是静默空白", async () => {
    const client = {
      list: vi.fn().mockRejectedValue(new Error("数据库锁异常")),
      resolve: vi.fn(),
    };
    render(<ApprovalInbox client={client} />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByText(/数据库锁异常/)).toBeTruthy();
  });
});
