// 单会话工作区的 6 个一级 Tab（文档 11）：严格控制在 6 项，永不折行。
export type SessionTabKey =
  | "overview"
  | "files"
  | "database"
  | "exec"
  | "persistence"
  | "more";

export const SESSION_TABS: ReadonlyArray<{ key: SessionTabKey; label: string }> = [
  { key: "overview", label: "概览与画像" },
  { key: "files", label: "文件管理" },
  { key: "database", label: "数据库与配置" },
  { key: "exec", label: "原生执行" },
  { key: "persistence", label: "隧道与驻留" },
  { key: "more", label: "更多" },
];
