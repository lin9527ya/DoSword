import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ToastProvider } from "./Toast";
import { SocksLocksPanel } from "./SocksLocksPanel";
import type { TunnelSocksAuthLock, TunnelSocksInfo } from "../api";

function serverWithLocks(
  locks: TunnelSocksAuthLock[],
  id = "socks-1",
  localAddr = "socks5://127.0.0.1:1080",
): TunnelSocksInfo {
  return {
    id,
    tunnelId: "tun-1",
    localAddr,
    port: 1080,
    locks,
  };
}

describe("SocksLocksPanel", () => {
  it("展示入口的 IP / 用户名 / 全局锁定并支持逐项与全部解锁", async () => {
    const locks: TunnelSocksAuthLock[] = [
      { scope: "ip", target: "203.0.113.9", remainingSecs: 30 },
      { scope: "username", target: "alice", remainingSecs: 40 },
      { scope: "global", target: "*", remainingSecs: 50 },
    ];
    const list = vi.fn().mockResolvedValue([serverWithLocks(locks)]);
    const unlock = vi.fn().mockResolvedValue({});
    render(
      <ToastProvider>
        <SocksLocksPanel client={{ list, unlock }} pollIntervalMs={0} tickMs={0} />
      </ToastProvider>,
    );

    expect(await screen.findByText("203.0.113.9")).toBeTruthy();
    expect(screen.getByText("alice")).toBeTruthy();
    expect(screen.getByText("剩余 30s")).toBeTruthy();
    expect(screen.getByText("全局")).toBeTruthy();
    expect(screen.getByText("共 3 个认证锁定", { exact: false })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "解锁 IP 203.0.113.9" }));
    await waitFor(() =>
      expect(unlock).toHaveBeenCalledWith("socks-1", { sourceIp: "203.0.113.9" }),
    );
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "解锁 用户名 alice" }).hasAttribute("disabled"),
      ).toBe(false),
    );

    fireEvent.click(screen.getByRole("button", { name: "解锁 用户名 alice" }));
    await waitFor(() =>
      expect(unlock).toHaveBeenLastCalledWith("socks-1", { username: "alice" }),
    );
    await waitFor(() =>
      expect(
        screen
          .getByRole("button", {
            name: "解除全局锁定（清空 socks5://127.0.0.1:1080 全部锁定）",
          })
          .hasAttribute("disabled"),
      ).toBe(false),
    );

    fireEvent.click(
      screen.getByRole("button", {
        name: "解除全局锁定（清空 socks5://127.0.0.1:1080 全部锁定）",
      }),
    );
    await waitFor(() =>
      expect(unlock).toHaveBeenLastCalledWith("socks-1", {}),
    );
    await waitFor(() =>
      expect(
        screen
          .getByRole("button", { name: "解除 socks5://127.0.0.1:1080 全部锁定" })
          .hasAttribute("disabled"),
      ).toBe(false),
    );

    fireEvent.click(
      screen.getByRole("button", { name: "解除 socks5://127.0.0.1:1080 全部锁定" }),
    );
    await waitFor(() => expect(unlock).toHaveBeenCalledTimes(4));
    expect(unlock).toHaveBeenLastCalledWith("socks-1", {});
  });

  it("无入口与无锁定时显示空态", async () => {
    const list = vi
      .fn()
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([serverWithLocks([], "socks-2", "socks5://127.0.0.1:1081")]);
    const { rerender } = render(
      <ToastProvider>
        <SocksLocksPanel client={{ list, unlock: vi.fn() }} pollIntervalMs={0} tickMs={0} />
      </ToastProvider>,
    );
    expect(await screen.findByText("当前没有运行中的本地 SOCKS5 入口。")).toBeTruthy();
    rerender(
      <ToastProvider>
        <SocksLocksPanel
          client={{ list, unlock: vi.fn() }}
          pollIntervalMs={0}
          tickMs={0}
        />
      </ToastProvider>,
    );
    // 触发刷新按钮拉取第二次列表
    fireEvent.click(screen.getByRole("button", { name: /刷新/ }));
    expect(await screen.findByText("socks5://127.0.0.1:1081")).toBeTruthy();
    expect(screen.getByText("无认证锁定")).toBeTruthy();
  });

  it("倒计时归零前推送即将到期提醒，到期后推送到期提醒", async () => {
    vi.useFakeTimers();
    try {
      const list = vi
        .fn()
        .mockResolvedValue([
          serverWithLocks([{ scope: "username", target: "alice", remainingSecs: 2 }]),
        ]);
      render(
        <ToastProvider>
          <SocksLocksPanel
            client={{ list, unlock: vi.fn() }}
            pollIntervalMs={0}
            tickMs={1000}
          />
        </ToastProvider>,
      );
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByText("剩余 2s")).toBeTruthy();
      expect(screen.getByText("即将到期")).toBeTruthy();
      expect(screen.getByText(/SOCKS5 锁定即将到期：用户名 alice 剩余 2s/)).toBeTruthy();

      await act(async () => {
        vi.advanceTimersByTime(2100);
      });
      expect(screen.getByText("已到期")).toBeTruthy();
      expect(screen.getByText(/SOCKS5 锁定已到期：用户名 alice/)).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("列表加载失败显示错误", async () => {
    const list = vi.fn().mockRejectedValue(new Error("SOCKS5 注册表锁异常"));
    render(
      <ToastProvider>
        <SocksLocksPanel client={{ list, unlock: vi.fn() }} pollIntervalMs={0} tickMs={0} />
      </ToastProvider>,
    );
    expect(await screen.findByText(/SOCKS5 注册表锁异常/)).toBeTruthy();
  });
});
