import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { KgPanel } from "./KgPanel";
import type { KgGraph, KgNode, KgStats } from "../api";

function node(overrides: Partial<KgNode> = {}): KgNode {
  return {
    id: "host-1",
    nodeType: "host",
    name: "web-01",
    instanceScope: "pod-a",
    track: "fact",
    status: "observed",
    trustLevel: "deterministic_parsed",
    confidence: 90,
    attrs: { os: "linux" },
    evidence: { source: "probe:1" },
    observedAt: "2026-12-29T10:00:00Z",
    ttlSec: null,
    updatedAt: "2026-12-29T10:00:00Z",
    contextApproved: false,
    ...overrides,
  };
}

function stats(overrides: Partial<KgStats> = {}): KgStats {
  return {
    nodes: 2,
    facts: 1,
    hypotheses: 1,
    edges: 1,
    stale: 0,
    untrustedWithheld: 0,
    ...overrides,
  };
}

describe("KgPanel", () => {
  it("展示统计、事实/假设/关系边，并批准不可信节点进入上下文", async () => {
    const fact = node({
      id: "raw-1",
      name: "raw.txt",
      nodeType: "config_source",
      trustLevel: "untrusted_target_data",
      attrs: { content: "<img src=x onerror=alert(1)>" },
    });
    const hyp = node({
      id: "hyp-1",
      name: "redis 未授权",
      nodeType: "service",
      track: "hypothesis",
      status: "unverified",
      confidence: 40,
    });
    const graph: KgGraph = {
      nodes: [fact, hyp],
      edges: [{ id: "e1", srcId: "host-1", edgeType: "runs_on", dstId: "raw-1", evidence: {}, observedAt: "" }],
    };
    const approve = vi.fn().mockResolvedValue({ ...fact, contextApproved: true });
    const client = {
      query: vi.fn().mockResolvedValue(graph),
      stats: vi.fn().mockResolvedValue(stats()),
      approve,
      reject: vi.fn(),
    };
    const { container } = render(<KgPanel client={client} />);
    expect(await screen.findByText("raw.txt")).toBeTruthy();
    expect(screen.getByTestId("kg-stats").textContent).toContain("事实 1");
    expect(screen.getByText("redis 未授权")).toBeTruthy();
    expect(screen.getByText("关系边（1）")).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    fireEvent.click(screen.getByText("批准入上下文"));
    await waitFor(() => expect(approve).toHaveBeenCalledWith("raw-1"));
    await waitFor(() => expect(screen.queryByText("批准入上下文")).toBeNull());
  });

  it("拒绝假设必须填写理由，提交后状态变为 rejected", async () => {
    const hyp = node({
      id: "hyp-2",
      name: "mysql 弱口令",
      nodeType: "service",
      track: "hypothesis",
      status: "unverified",
      confidence: 35,
    });
    const reject = vi.fn().mockResolvedValue({ ...hyp, status: "rejected" });
    const client = {
      query: vi.fn().mockResolvedValue({ nodes: [hyp], edges: [] }),
      stats: vi.fn().mockResolvedValue(stats({ facts: 0, nodes: 1 })),
      approve: vi.fn(),
      reject,
    };
    render(<KgPanel client={client} />);
    expect(await screen.findByText("mysql 弱口令")).toBeTruthy();
    fireEvent.click(screen.getByText("拒绝假设"));
    expect(screen.getByRole("alert").textContent).toContain("必须填写理由");
    expect(reject).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("拒绝理由-hyp-2"), {
      target: { value: "端口不可达" },
    });
    fireEvent.click(screen.getByText("拒绝假设"));
    await waitFor(() => expect(reject).toHaveBeenCalledWith("hyp-2", "端口不可达"));
    await waitFor(() => expect(screen.getByText("rejected")).toBeTruthy());
    expect(screen.queryByText("拒绝假设")).toBeNull();
  });

  it("加载失败时显示错误", async () => {
    const client = {
      query: vi.fn().mockRejectedValue(new Error("数据库锁异常")),
      stats: vi.fn().mockResolvedValue(stats({ nodes: 0 })),
      approve: vi.fn(),
      reject: vi.fn(),
    };
    render(<KgPanel client={client} />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByText(/数据库锁异常/)).toBeTruthy();
  });
});
