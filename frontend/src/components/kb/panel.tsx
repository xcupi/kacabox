import { cn } from "@/lib/utils";

/**
 * Glass panel — the default surface for KacaBox content blocks.
 * Use `Card` from components/ui only where an opaque surface is needed
 * (e.g. dense tables over busy backgrounds).
 */
function Panel({ className, ...props }: React.ComponentProps<"section">) {
  return (
    <section
      data-slot="panel"
      className={cn("glass flex min-w-0 flex-col rounded-xl border border-glass-border text-card-foreground", className)}
      {...props}
    />
  );
}

function PanelHeader({ className, ...props }: React.ComponentProps<"header">) {
  return (
    <header
      data-slot="panel-header"
      className={cn("flex items-start justify-between gap-3 px-5 pt-4 pb-3", className)}
      {...props}
    />
  );
}

function PanelTitle({ className, ...props }: React.ComponentProps<"h2">) {
  return (
    <h2
      data-slot="panel-title"
      className={cn("flex items-center gap-2 text-sm font-semibold tracking-tight text-foreground [&_svg]:size-4 [&_svg]:text-muted-foreground", className)}
      {...props}
    />
  );
}

function PanelDescription({ className, ...props }: React.ComponentProps<"p">) {
  return <p data-slot="panel-description" className={cn("mt-1 text-xs text-muted-foreground", className)} {...props} />;
}

function PanelContent({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="panel-content" className={cn("px-5 pb-5", className)} {...props} />;
}

function PanelFooter({ className, ...props }: React.ComponentProps<"footer">) {
  return (
    <footer
      data-slot="panel-footer"
      className={cn("flex items-center gap-2 border-t border-glass-border px-5 py-3", className)}
      {...props}
    />
  );
}

export { Panel, PanelHeader, PanelTitle, PanelDescription, PanelContent, PanelFooter };
