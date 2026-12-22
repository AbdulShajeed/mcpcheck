import type { RiskLevel } from "@/lib/rules/types";

export const RISK_LABELS: Record<RiskLevel, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  none: "Clean",
};

const BADGE_STYLES: Record<RiskLevel, string> = {
  high: "border-red-500/30 bg-red-500/10 text-red-700 dark:border-red-400/30 dark:bg-red-500/15 dark:text-red-300",
  medium:
    "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300",
  low: "border-sky-500/35 bg-sky-500/10 text-sky-800 dark:border-sky-400/30 dark:bg-sky-500/15 dark:text-sky-300",
  none: "border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300",
};

const DOT_STYLES: Record<RiskLevel, string> = {
  high: "bg-red-500 dark:bg-red-400",
  medium: "bg-amber-500 dark:bg-amber-400",
  low: "bg-sky-500 dark:bg-sky-400",
  none: "bg-emerald-500 dark:bg-emerald-400",
};

export interface SeverityBadgeProps {
  level: RiskLevel;
  label?: string;
  size?: "sm" | "md";
}

export function SeverityBadge({
  level,
  label,
  size = "sm",
}: SeverityBadgeProps) {
  const sizeClass =
    size === "md" ? "px-2.5 py-1 text-xs" : "px-2 py-0.5 text-xs";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold ${sizeClass} ${BADGE_STYLES[level]}`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${DOT_STYLES[level]}`}
      />
      {label ?? RISK_LABELS[level]}
    </span>
  );
}
