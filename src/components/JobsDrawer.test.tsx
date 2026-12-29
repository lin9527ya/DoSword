import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { JobsDrawer } from "./JobsDrawer";
import type { OpJob } from "../api";

function job(overrides: Partial<OpJob> = {}): OpJob {
  return {
    id: "job_000000000001",
    op: "fs.grep",
    paramsDigest: "abcdef0123456789",
    status: "running",
    createdAt: "2026-12-29T10:00:00Z",
    startedAt: "2026-12-29T10:00:01Z",
    finishedAt: null,
    result: null,
    error: null,
    ...overrides,
  };
}

describe("JobsDrawer", () => {
  it("关闭时返回 null", () => {
    const { container } = render(
      <JobsDrawer open={false} onClose={() => {}} client={{ list: vi.fn(), cancel: vi.fn() }} />,
    );
    expect(container.firstChild).toBeNull();
  });

  it("列出任务，运行中可取消并刷新列表", async () => {
    const running = job();
    const done = job({ id: "job_2", op: "fs.read", status: "succeeded" });
    const list = vi
      .fn()
      .mockResolvedValueOnce([running, done])
      .mockResolvedValueOnce([{ ...running, status: "cancelled" }, done]);
    const cancel = vi.fn().mockResolvedValue({
      status: "ok",
      errorCode: null,
      executionMode: "local",
      riskTier: "L1",
      trustLevel: "local_trusted",
      data: { cancelRequested: true },
      meta: {},
    });
    render(
      <JobsDrawer open onClose={() => {}} client={{ list, cancel }} pollMs={0} />,
    );
    expect(await screen.findByText("fs.grep")).toBeTruthy();
    expect(screen.getByText("执行中")).toBeTruthy();
    expect(screen.getByText("已完成")).toBeTruthy();
    const buttons = screen.getAllByText("取消");
    expect(buttons.length).toBe(1);
    fireEvent.click(buttons[0]);
    await waitFor(() => expect(cancel).toHaveBeenCalledWith("job_000000000001"));
    await waitFor(() => expect(screen.getByText("已取消")).toBeTruthy());
  });

  it("列表加载失败显示错误", async () => {
    const client = {
      list: vi.fn().mockRejectedValue(new Error("数据库锁异常")),
      cancel: vi.fn(),
    };
    render(<JobsDrawer open onClose={() => {}} client={client} pollMs={0} />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByText(/数据库锁异常/)).toBeTruthy();
  });
});
