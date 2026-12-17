"use client";

import * as React from "react";
import { MessageSquarePlusIcon, MessagesSquareIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import {
  Panel,
  PanelContent,
  PanelDescription,
  PanelHeader,
  PanelTitle,
  TLP_LEVELS,
  TlpBadge,
  type TlpLevel,
} from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { strings } from "@/content/strings";
import { apiFetch, type SocNote } from "@/lib/api";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import { cn } from "@/lib/utils";

/** SocNoteCreate limits (backend/app/schemas/sample.py). */
const MIN_CONTENT = 2;
const MAX_CONTENT = 5000;
const MAX_TICKET = 120;

function initials(email: string): string {
  const name = email.split("@")[0] ?? "";
  const parts = name.split(/[._-]+/).filter(Boolean);
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2)).toUpperCase();
}

interface NotesTabProps {
  sha256: string;
  notes: SocNote[];
  canAnalyze: boolean;
  onSaved: () => void;
}

export function NotesTab({ sha256, notes, canAnalyze, onSaved }: NotesTabProps) {
  const [tlp, setTlp] = React.useState<TlpLevel>("TLP:AMBER");
  const [ticket, setTicket] = React.useState("");
  const [content, setContent] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const now = new Date();
  const length = content.trim().length;

  async function save(event: React.FormEvent) {
    event.preventDefault();
    if (length < MIN_CONTENT) return;
    setSaving(true);
    setError(null);
    try {
      await apiFetch<SocNote>(`/api/v1/samples/${sha256}/notes`, {
        method: "POST",
        body: JSON.stringify({ tlp, ticket_ref: ticket.trim() || null, content }),
      });
      setContent("");
      setTicket("");
      toast.success(strings.report.noteSaved);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <Panel aria-labelledby="add-note-title" className="lg:self-start">
        <PanelHeader>
          <PanelTitle id="add-note-title">
            <MessageSquarePlusIcon aria-hidden /> {strings.report.addNote}
          </PanelTitle>
        </PanelHeader>
        <PanelContent>
          {canAnalyze ? (
            <form onSubmit={save} className="grid gap-4">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label htmlFor="note-tlp">{strings.report.noteTlp}</Label>
                  <Select value={tlp} onValueChange={(v) => setTlp(v as TlpLevel)}>
                    <SelectTrigger id="note-tlp" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {TLP_LEVELS.map((level) => (
                        <SelectItem key={level} value={level}>
                          <TlpBadge tlp={level} />
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="note-ticket">
                    {strings.report.noteTicket}{" "}
                    <span className="font-normal text-muted-foreground">({strings.report.optional})</span>
                  </Label>
                  <Input
                    id="note-ticket"
                    value={ticket}
                    maxLength={MAX_TICKET}
                    onChange={(e) => setTicket(e.target.value)}
                    placeholder={strings.report.noteTicketPlaceholder}
                  />
                </div>
              </div>
              <p className="-mt-2 text-xs text-muted-foreground">{strings.tlp[tlp]}</p>
              <div className="grid gap-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="note-content">{strings.report.noteContent}</Label>
                  <span
                    className={cn(
                      "text-xs tabular-nums",
                      content.length > MAX_CONTENT ? "text-destructive" : "text-muted-foreground",
                    )}
                  >
                    {strings.report.noteCount(content.length, MAX_CONTENT)}
                  </span>
                </div>
                <Textarea
                  id="note-content"
                  required
                  rows={6}
                  maxLength={MAX_CONTENT}
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  placeholder={strings.report.notePlaceholder}
                  className="min-h-32 bg-background/40"
                />
              </div>
              {error && (
                <p role="alert" className="text-sm text-destructive">
                  {error}
                </p>
              )}
              <Button type="submit" disabled={saving || length < MIN_CONTENT} className="justify-self-start">
                {saving && <Spinner />} {strings.report.noteSave}
              </Button>
            </form>
          ) : (
            <p className="text-sm text-muted-foreground">{strings.session.readOnlyNotice}</p>
          )}
        </PanelContent>
      </Panel>

      <Panel aria-labelledby="notes-title">
        <PanelHeader>
          <div className="min-w-0">
            <PanelTitle id="notes-title">
              <MessagesSquareIcon aria-hidden /> {strings.report.notesTitle}
              <span className="font-normal text-muted-foreground">· {notes.length}</span>
            </PanelTitle>
            <PanelDescription>{strings.report.notesHint}</PanelDescription>
          </div>
        </PanelHeader>
        <PanelContent>
          {notes.length === 0 ? (
            <Empty className="py-10">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <MessagesSquareIcon />
                </EmptyMedia>
                <EmptyTitle>{strings.empty.noNotes}</EmptyTitle>
              </EmptyHeader>
            </Empty>
          ) : (
            <ol className="relative space-y-5 before:absolute before:top-2 before:bottom-2 before:left-4 before:w-px before:bg-glass-border">
              {notes.map((note) => (
                <li key={note.id} className="relative flex gap-3">
                  <span
                    aria-hidden
                    className="relative z-10 flex size-8 shrink-0 items-center justify-center rounded-full border border-glass-border bg-popover text-[11px] font-semibold text-foreground"
                  >
                    {initials(note.author_email)}
                  </span>
                  <article className="min-w-0 flex-1">
                    <header className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                      <span className="font-medium text-foreground">{note.author_email}</span>
                      <TlpBadge tlp={note.tlp} className="h-5 text-[11px]" />
                      {note.ticket_ref && (
                        <span className="inline-flex items-center gap-1 rounded-[5px] border border-white/10 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                          <TicketIcon className="size-3" aria-hidden /> {note.ticket_ref}
                        </span>
                      )}
                      <time
                        dateTime={note.created_at}
                        title={formatTimestamp(note.created_at)}
                        className="text-muted-foreground"
                      >
                        {formatRelativeTime(note.created_at, now)}
                      </time>
                    </header>
                    <p className="mt-1.5 text-sm break-words whitespace-pre-wrap text-foreground/90">{note.content}</p>
                  </article>
                </li>
              ))}
            </ol>
          )}
        </PanelContent>
      </Panel>
    </div>
  );
}
