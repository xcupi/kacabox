"use client";

import * as React from "react";
import { CheckIcon, CopyIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { copyToClipboard } from "@/lib/clipboard";
import { cn } from "@/lib/utils";

interface CopyButtonProps {
  value: string;
  /** Accessible name and tooltip, e.g. "Copy SHA-256". */
  label?: string;
  size?: "icon-xs" | "icon-sm" | "icon";
  className?: string;
}

/** Icon button that copies `value` and confirms with a check mark. */
export function CopyButton({ value, label = strings.actions.copy, size = "icon-xs", className }: CopyButtonProps) {
  const [copied, setCopied] = React.useState(false);
  const timer = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  React.useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  async function onCopy() {
    const ok = await copyToClipboard(value);
    if (!ok) {
      toast.error("Copy failed — select the text and copy it manually.");
      return;
    }
    setCopied(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1500);
  }

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size={size}
          onClick={onCopy}
          aria-label={copied ? strings.actions.copied : label}
          className={cn("text-muted-foreground hover:text-foreground", className)}
        >
          {copied ? <CheckIcon className="text-clean" /> : <CopyIcon />}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{copied ? strings.actions.copied : label}</TooltipContent>
    </Tooltip>
  );
}
