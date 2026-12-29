import { useEffect, useMemo, useRef, useState } from "react";

export type PaletteAction = {
  id: string;
  label: string;
  hint?: string;
  run: () => void;
};

/** Ctrl/Cmd+K 全局命令面板。关闭时返回 null，不占任何布局。 */
export function CommandPalette({
  open,
  onClose,
  actions,
}: {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
}) {
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setIndex(0);
      queueMicrotask(() => inputRef.current?.focus());
    }
  }, [open]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return actions;
    return actions.filter(
      (action) =>
        action.label.toLowerCase().includes(needle) ||
        (action.hint ?? "").toLowerCase().includes(needle) ||
        action.id.toLowerCase().includes(needle),
    );
  }, [actions, query]);

  if (!open) return null;

  function runAction(action: PaletteAction | undefined) {
    if (!action) return;
    action.run();
    onClose();
  }

  return (
    <div
      className="palette-overlay"
      onMouseDown={onClose}
      data-testid="palette-overlay"
    >
      <div
        className="palette"
        role="dialog"
        aria-label="命令面板"
        onMouseDown={(event) => event.stopPropagation()}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            onClose();
          } else if (event.key === "ArrowDown") {
            event.preventDefault();
            setIndex((current) => Math.min(current + 1, filtered.length - 1));
          } else if (event.key === "ArrowUp") {
            event.preventDefault();
            setIndex((current) => Math.max(current - 1, 0));
          } else if (event.key === "Enter") {
            event.preventDefault();
            runAction(filtered[index]);
          }
        }}
      >
        <input
          ref={inputRef}
          className="palette-input"
          aria-label="搜索命令"
          placeholder="输入命令或目标名称…"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setIndex(0);
          }}
        />
        <ul className="palette-list" role="listbox">
          {filtered.length === 0 && (
            <li className="palette-empty">没有匹配的命令</li>
          )}
          {filtered.map((action, position) => (
            <li key={action.id}>
              <button
                type="button"
                role="option"
                aria-selected={position === index}
                className={`palette-item ${position === index ? "active" : ""}`}
                onMouseEnter={() => setIndex(position)}
                onClick={() => runAction(action)}
              >
                <span>{action.label}</span>
                {action.hint && <kbd>{action.hint}</kbd>}
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
