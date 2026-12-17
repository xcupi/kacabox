"use client";

import * as React from "react";
import { SearchIcon, XIcon } from "lucide-react";

import { VerdictIcon } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { strings } from "@/content/strings";
import {
  hasActiveFilters,
  SCORE_PRESETS,
  VERDICT_FILTERS,
  type SampleFilters,
  type VerdictFilter,
} from "@/lib/sample-filters";

const SEARCH_DEBOUNCE_MS = 300;

interface SamplesFiltersProps {
  filters: SampleFilters;
  onChange: (changes: Partial<SampleFilters>) => void;
  onClear: () => void;
}

/** One filter row above the table: search (debounced), verdict, minimum score, clear. */
export function SamplesFilters({ filters, onChange, onClear }: SamplesFiltersProps) {
  const [draft, setDraft] = React.useState(filters.q);
  // Last query this component wrote to the URL, so its own echo does not overwrite newer typing.
  const written = React.useRef(filters.q);
  const onChangeRef = React.useRef(onChange);
  React.useEffect(() => {
    onChangeRef.current = onChange;
  });

  // The URL changed from elsewhere (back button, command palette, a link): show it.
  React.useEffect(() => {
    if (filters.q !== written.current) {
      written.current = filters.q;
      setDraft(filters.q);
    }
  }, [filters.q]);

  const commit = React.useCallback((value: string) => {
    const q = value.trim();
    if (q === written.current) return;
    written.current = q;
    onChangeRef.current({ q });
  }, []);

  React.useEffect(() => {
    const timer = setTimeout(() => commit(draft), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [draft, commit]);

  const scoreOptions = [...SCORE_PRESETS];
  if (filters.minScore !== null && !scoreOptions.includes(filters.minScore)) {
    scoreOptions.push(filters.minScore);
    scoreOptions.sort((a, b) => a - b);
  }

  return (
    <div role="search" className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
      <div className="relative min-w-0 flex-1 sm:min-w-72">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
        <Input
          type="text"
          inputMode="search"
          enterKeyHint="search"
          autoComplete="off"
          spellCheck={false}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              commit(draft);
            } else if (e.key === "Escape" && draft) {
              e.preventDefault();
              setDraft("");
              commit("");
            }
          }}
          placeholder={strings.search.placeholder}
          aria-label={strings.samplesPage.searchLabel}
          className="bg-background/40 pr-9 pl-8"
        />
        {draft && (
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label={strings.search.clear}
            onClick={() => {
              setDraft("");
              commit("");
            }}
            className="absolute top-1/2 right-1.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
          >
            <XIcon />
          </Button>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2 sm:flex">
        <Select
          value={filters.verdict ?? "all"}
          onValueChange={(value) => onChange({ verdict: value === "all" ? null : (value as VerdictFilter) })}
        >
          <SelectTrigger className="w-full bg-background/40 sm:w-40" aria-label={strings.samplesPage.verdictLabel}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{strings.search.allVerdicts}</SelectItem>
            {VERDICT_FILTERS.map((v) => (
              <SelectItem key={v} value={v}>
                <VerdictIcon verdict={v} /> {strings.verdict[v]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select
          value={filters.minScore !== null ? String(filters.minScore) : "any"}
          onValueChange={(value) => onChange({ minScore: value === "any" ? null : Number(value) })}
        >
          <SelectTrigger className="w-full bg-background/40 sm:w-36" aria-label={strings.samplesPage.scoreLabel}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="any">{strings.search.anyScore}</SelectItem>
            {scoreOptions.map((n) => (
              <SelectItem key={n} value={String(n)}>
                {strings.search.scoreAtLeast(n)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {hasActiveFilters(filters) && (
        <Button
          type="button"
          variant="ghost"
          onClick={() => {
            written.current = "";
            setDraft("");
            onClear();
          }}
          className="text-muted-foreground hover:text-foreground"
        >
          <XIcon /> {strings.actions.clearFilters}
        </Button>
      )}
    </div>
  );
}
