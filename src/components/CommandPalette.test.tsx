import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CommandPalette } from "./CommandPalette";

describe("CommandPalette", () => {
  it("关闭时返回 null", () => {
    const { container } = render(
      <CommandPalette open={false} onClose={() => {}} actions={[]} />,
    );
    expect(container.firstChild).toBeNull();
  });

  it("按关键字过滤，点击执行并关闭", () => {
    const onClose = vi.fn();
    const goHome = vi.fn();
    const goSettings = vi.fn();
    render(
      <CommandPalette
        open
        onClose={onClose}
        actions={[
          { id: "home", label: "前往资产首页", run: goHome },
          { id: "settings", label: "系统设置", run: goSettings },
        ]}
      />,
    );
    const input = screen.getByLabelText("搜索命令");
    fireEvent.change(input, { target: { value: "设置" } });
    expect(screen.queryByText("前往资产首页")).toBeNull();
    fireEvent.click(screen.getByText("系统设置"));
    expect(goSettings).toHaveBeenCalledTimes(1);
    expect(goHome).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("Escape 关闭面板", () => {
    const onClose = vi.fn();
    render(
      <CommandPalette
        open
        onClose={onClose}
        actions={[{ id: "home", label: "首页", run: () => {} }]}
      />,
    );
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
