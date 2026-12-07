import { RotateCcw, Trash2 } from "lucide-react";
import { useLayoutEffect, useRef, useState } from "react";

interface ConfirmClearControlProps {
  label: string;
  confirmLabel?: string;
  onConfirm: () => void;
  canUndo?: boolean;
  onUndo?: () => void;
  disabled?: boolean;
}

type FocusTarget = "cancel" | "clear" | "undo";

export function ConfirmClearControl({
  label,
  confirmLabel = "Confirm",
  onConfirm,
  canUndo = false,
  onUndo,
  disabled = false,
}: ConfirmClearControlProps) {
  const [armed, setArmed] = useState(false);
  const [focusRequest, setFocusRequest] = useState<{ target: FocusTarget } | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const cancelRef = useRef<HTMLButtonElement | null>(null);
  const undoRef = useRef<HTMLButtonElement | null>(null);
  const groupRef = useRef<HTMLSpanElement | null>(null);
  useLayoutEffect(() => {
    if (!focusRequest) return;
    if (focusRequest.target === "cancel") {
      cancelRef.current?.focus();
      return;
    }
    const clearControl = triggerRef.current?.disabled ? groupRef.current : triggerRef.current;
    const target = focusRequest.target === "undo" ? undoRef.current ?? clearControl : clearControl;
    target?.focus();
  }, [focusRequest]);

  const handleCancel = () => {
    setFocusRequest({ target: "clear" });
    setArmed(false);
  };

  const handleConfirm = () => {
    setFocusRequest({ target: onUndo ? "undo" : "clear" });
    setArmed(false);
    onConfirm();
  };

  if (armed) {
    return (
      <span
        className="btn-group"
        role="group"
        aria-label={`Confirm ${label}`}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.preventDefault();
            handleCancel();
          }
        }}
      >
        <button type="button" className="btn btn-danger" onClick={handleConfirm} disabled={disabled}>
          {confirmLabel}
        </button>
        <button ref={cancelRef} type="button" className="btn" onClick={handleCancel}>
          Cancel
        </button>
      </span>
    );
  }

  return (
    <span ref={groupRef} className="btn-group" role="group" aria-label={label} tabIndex={-1}>
      <button
        ref={triggerRef}
        type="button"
        className="btn"
        onClick={() => {
          setArmed(true);
          setFocusRequest({ target: "cancel" });
        }}
        disabled={disabled}
      >
        <Trash2 size={14} aria-hidden="true" />
        <span>{label}</span>
      </button>
      {canUndo && onUndo && (
        <button
          ref={undoRef}
          type="button"
          className="btn"
          aria-label={`Undo ${label}`}
          onClick={() => {
            setFocusRequest({ target: "clear" });
            onUndo();
          }}
        >
          <RotateCcw size={14} aria-hidden="true" />
          <span>Undo</span>
        </button>
      )}
    </span>
  );
}
