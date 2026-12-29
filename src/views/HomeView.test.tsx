import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { HomeView } from "./HomeView";
import type { Dashboard, ShellPage } from "../api";

const dashboard: Dashboard = {
  workspaces: [
    { id: "w1", name: "生产", authorizationScope: "10.0.0.0/8", expiresAt: null, createdAt: "" },
    { id: "w2", name: "测试", authorizationScope: "127.0.0.1", expiresAt: null, createdAt: "" },
  ],
  shellStats: { total: 2, online: 1, lastConnectedAt: null, tags: [], byWorkspace: [] },
  auditEvents: [],
};

const page: ShellPage = {
  total: 2,
  items: [
    {
      id: "s1",
      workspaceId: "w1",
      name: "web-1",
      endpoint: "http://10.0.0.5/x.php",
      runtime: "php",
      protocolId: "builtin.php.v1",
      status: "online",
      lastConnectedAt: null,
      tags: ["prod"],
      hasPassword: true,
    },
    {
      id: "s2",
      workspaceId: "w2",
      name: "web-2",
      endpoint: "http://127.0.0.1/y.jsp",
      runtime: "jsp",
      protocolId: "builtin.jsp.v1",
      status: "offline",
      lastConnectedAt: null,
      tags: [],
      hasPassword: false,
    },
  ],
};

describe("HomeView", () => {
  it("展示资产表格，双击行进入单会话工作区（两段式布局切换）", async () => {
    const onNavigate = vi.fn();
    render(
      <HomeView
        onNavigate={onNavigate}
        client={{
          dashboard: vi.fn().mockResolvedValue(dashboard),
          queryShells: vi.fn().mockResolvedValue(page),
        }}
      />,
    );
    expect(await screen.findByText("web-1")).toBeTruthy();
    expect(screen.getByText("web-2")).toBeTruthy();
    fireEvent.doubleClick(screen.getByText("web-1").closest("tr")!);
    expect(onNavigate).toHaveBeenCalledWith({
      kind: "shell",
      shellId: "s1",
      shellName: "web-1",
    });
  });

  it("搜索与工作区胶囊触发服务端查询", async () => {
    const queryShells = vi.fn().mockResolvedValue(page);
    render(
      <HomeView
        onNavigate={() => {}}
        client={{ dashboard: vi.fn().mockResolvedValue(dashboard), queryShells }}
      />,
    );
    await screen.findByText("web-1");
    fireEvent.change(screen.getByLabelText("搜索资产"), { target: { value: "api" } });
    await waitFor(() =>
      expect(queryShells).toHaveBeenLastCalledWith(
        expect.objectContaining({ query: "api", workspaceId: null }),
      ),
    );
    fireEvent.click(screen.getByRole("tab", { name: "测试" }));
    await waitFor(() =>
      expect(queryShells).toHaveBeenLastCalledWith(
        expect.objectContaining({ query: "api", workspaceId: "w2" }),
      ),
    );
  });

  it("点「打开」也可进入工作区", async () => {
    const onNavigate = vi.fn();
    render(
      <HomeView
        onNavigate={onNavigate}
        client={{
          dashboard: vi.fn().mockResolvedValue(dashboard),
          queryShells: vi.fn().mockResolvedValue(page),
        }}
      />,
    );
    await screen.findByText("web-2");
    fireEvent.click(screen.getAllByText("打开")[1]);
    expect(onNavigate).toHaveBeenCalledWith({
      kind: "shell",
      shellId: "s2",
      shellName: "web-2",
    });
  });
});
