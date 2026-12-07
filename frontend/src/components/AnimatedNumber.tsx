import type { ReactNode } from "react";
import { useAnimatedNumber } from "../hooks/useAnimatedNumber";

interface AnimatedNumberProps {
  value: number;
  decimals?: number;
  children?: (value: number) => ReactNode;
}

export function AnimatedNumber({ value, decimals = 0, children }: AnimatedNumberProps) {
  const animated = useAnimatedNumber(value);
  if (children) {
    return <>{children(animated)}</>;
  }
  return <>{Number.isFinite(animated) ? animated.toFixed(decimals) : "0"}</>;
}
