import { describe, expect, it } from "vitest";
import { SESSION_TABS } from "./sessionTabs";

describe("sessionTabs", () => {
  it("单会话工作区严格为 6 个一级 Tab，顺序与文档 11 一致", () => {
    expect(SESSION_TABS).toHaveLength(6);
    expect(SESSION_TABS.map((tab) => tab.label)).toEqual([
      "概览与画像",
      "文件管理",
      "数据库与配置",
      "原生执行",
      "隧道与驻留",
      "更多",
    ]);
    expect(new Set(SESSION_TABS.map((tab) => tab.key)).size).toBe(6);
  });
});
