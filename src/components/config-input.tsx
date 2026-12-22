"use client";

import { useRef, useState, type ChangeEvent, type DragEvent } from "react";
import { EXAMPLE_CONFIGS, type ExampleConfig } from "@/lib/examples/samples";

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB

export interface ConfigInputProps {
  value: string;
  onChange: (next: string) => void;
  activeExampleId: string | null;
  onSelectExample: (example: ExampleConfig) => void;
  onClear: () => void;
  hasError?: boolean;
}

export function ConfigInput({
  value,
  onChange,
  activeExampleId,
  onSelectExample,
  onClear,
  hasError = false,
}: ConfigInputProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [loadedFilename, setLoadedFilename] = useState<string | null>(null);

  async function readConfigFile(file: File) {
    setFileError(null);
    if (file.size > MAX_FILE_BYTES) {
      setFileError("File is larger than 1 MB. Please choose a smaller JSON config.");
      return;
    }
    try {
      const text = await file.text();
      setLoadedFilename(file.name);
      onChange(text);
    } catch {
      setFileError("Could not read that file. Make sure it is a plain text JSON config.");
    }
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file) {
      void readConfigFile(file);
    }
    event.target.value = "";
  }

  function handleDragOver(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    if (!isDragging) setIsDragging(true);
  }

  function handleDragLeave(event: DragEvent<HTMLDivElement>) {
    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
      setIsDragging(false);
    }
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      void readConfigFile(file);
    }
  }

  function handleClear() {
    setFileError(null);
    setLoadedFilename(null);
    onClear();
  }

  function handleExampleClick(example: ExampleConfig) {
    setFileError(null);
    setLoadedFilename(null);
    onSelectExample(example);
  }

  return (
    <section
      aria-labelledby="config-input-heading"
      className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-zinc-950/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="config-input-heading" className="text-base font-semibold">
            MCP config JSON
          </h2>
          <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
            Paste JSON, drop a <code className="font-mono">.json</code> file, or load a labelled example. Everything runs locally in your browser.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json,text/plain"
            onChange={handleFileChange}
            className="sr-only"
            aria-label="Upload MCP config JSON file"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="rounded-lg border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-800 transition hover:border-zinc-400 hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:border-zinc-500 dark:hover:bg-zinc-800"
          >
            Upload .json
          </button>
          <button
            type="button"
            onClick={handleClear}
            disabled={value.length === 0}
            className="rounded-lg border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 transition hover:border-zinc-400 hover:bg-zinc-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:border-zinc-500 dark:hover:bg-zinc-800"
          >
            Clear
          </button>
        </div>
      </div>

      <div className="mt-4">
        <p className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
          Try a labelled example
        </p>
        <div className="mt-2 flex flex-wrap gap-2">
          {EXAMPLE_CONFIGS.map((example) => {
            const active = activeExampleId === example.id;
            return (
              <button
                key={example.id}
                type="button"
                aria-pressed={active}
                title={example.summary}
                onClick={() => handleExampleClick(example)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                  active
                    ? "border-indigo-600 bg-indigo-600 text-white dark:border-indigo-500 dark:bg-indigo-500"
                    : "border-zinc-200 bg-zinc-50 text-zinc-700 hover:border-zinc-400 hover:text-zinc-950 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:border-zinc-600 dark:hover:text-zinc-100"
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`h-1.5 w-1.5 rounded-full ${
                    active
                      ? "bg-white"
                      : example.kind === "risky"
                        ? "bg-red-500"
                        : "bg-emerald-500"
                  }`}
                />
                {example.label}
              </button>
            );
          })}
        </div>
      </div>

      <div
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`mt-4 rounded-xl border-2 border-dashed transition ${
          isDragging
            ? "border-indigo-500 bg-indigo-500/5"
            : hasError
              ? "border-red-400/70 dark:border-red-500/60"
              : "border-zinc-200 dark:border-zinc-800"
        }`}
      >
        <label htmlFor="mcp-config-textarea" className="sr-only">
          MCP server config JSON
        </label>
        <textarea
          id="mcp-config-textarea"
          value={value}
          onChange={(e) => {
            setLoadedFilename(null);
            setFileError(null);
            onChange(e.target.value);
          }}
          rows={14}
          spellCheck={false}
          placeholder={`{\n  "mcpServers": {\n    "filesystem": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.2", "/path/to/project"]\n    }\n  }\n}`}
          className="block w-full resize-y rounded-[10px] bg-transparent p-3.5 font-mono text-xs leading-relaxed text-zinc-900 placeholder:text-zinc-400 focus:outline-none dark:text-zinc-100 dark:placeholder:text-zinc-600 sm:text-sm"
        />
      </div>

      {loadedFilename && !fileError && (
        <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">
          Loaded <code className="font-mono">{loadedFilename}</code> locally in your browser.
        </p>
      )}

      {fileError && (
        <p
          role="alert"
          className="mt-2 text-xs font-medium text-red-700 dark:text-red-400"
        >
          {fileError}
        </p>
      )}
    </section>
  );
}
