import * as React from "react";
import { cn } from "@/lib/utils";

export function Alert({
  className,
  variant = "default",
  ...props
}: React.HTMLAttributes<HTMLDivElement> & { variant?: "default" | "error" }) {
  return (
    <div
      role="alert"
      className={cn(
        "rounded-md border px-4 py-3 text-sm",
        variant === "error"
          ? "border-foreground bg-foreground text-background"
          : "border-border bg-muted/50 text-foreground",
        className,
      )}
      {...props}
    />
  );
}
