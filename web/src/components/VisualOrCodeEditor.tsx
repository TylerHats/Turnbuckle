import React, { useEffect, useRef, useState } from 'react';
import * as yaml from 'js-yaml';

export type EditorViewMode = 'visual' | 'yaml' | 'json';

interface VisualOrCodeEditorProps<T> {
  title: string;
  description?: string;
  value: T;
  onChange: (next: T) => void;
  children: React.ReactNode;
  headerActions?: React.ReactNode;
}

/**
 * Dual-mode policy/config editor offering standard Visual controls alongside
 * synchronized YAML and JSON text editors with live validation.
 */
export function VisualOrCodeEditor<T>({
  title,
  description,
  value,
  onChange,
  children,
  headerActions
}: VisualOrCodeEditorProps<T>) {
  const [mode, setMode] = useState<EditorViewMode>('visual');
  const [codeText, setCodeText] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);
  const internalUpdateRef = useRef(false);

  useEffect(() => {
    if (internalUpdateRef.current) {
      internalUpdateRef.current = false;
      return;
    }
    // Never overwrite in-progress invalid text when a parent component re-renders
    if (parseError !== null) {
      return;
    }
    if (mode === 'yaml') {
      setCodeText(yaml.dump(value, { indent: 2, lineWidth: 100 }));
    } else if (mode === 'json') {
      setCodeText(JSON.stringify(value, null, 2));
    }
  }, [mode, value, parseError]);

  const parseCodeText = (text: string, targetMode: 'yaml' | 'json'): T => {
    const parsed = (targetMode === 'yaml' ? yaml.load(text) : JSON.parse(text)) as T;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Configuration must be an object.');
    }
    return parsed;
  };

  const handleCodeChange = (nextText: string) => {
    setCodeText(nextText);
    if (mode === 'visual') return;
    try {
      const parsed = parseCodeText(nextText, mode);
      internalUpdateRef.current = true;
      onChange(parsed);
      setParseError(null);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Invalid syntax');
    }
  };

  const switchMode = (nextMode: EditorViewMode) => {
    if (nextMode === mode) return;
    if (mode !== 'visual') {
      try {
        const parsed = parseCodeText(codeText, mode);
        internalUpdateRef.current = false;
        onChange(parsed);
        setParseError(null);
      } catch (err) {
        setParseError(err instanceof Error ? err.message : 'Invalid syntax');
        return;
      }
    }
    setMode(nextMode);
  };

  const formatAndApply = () => {
    if (mode === 'visual') return;
    try {
      const parsed = parseCodeText(codeText, mode);
      internalUpdateRef.current = false;
      onChange(parsed);
      setCodeText(
        mode === 'yaml'
          ? yaml.dump(parsed, { indent: 2, lineWidth: 100 })
          : JSON.stringify(parsed, null, 2)
      );
      setParseError(null);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Invalid syntax');
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-white">{title}</h3>
          {description && (
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{description}</p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {headerActions}
          <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 p-0.5 text-xs font-medium">
            {(['visual', 'yaml', 'json'] as EditorViewMode[]).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => switchMode(m)}
                className={`px-2.5 py-1 rounded-md uppercase tracking-wide transition ${
                  mode === m
                    ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {m}
              </button>
            ))}
          </div>
        </div>
      </div>

      {mode === 'visual' ? (
        children
      ) : (
        <div className="space-y-2">
          {parseError && (
            <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-900 text-xs text-red-700 dark:text-red-300">
              Syntax error: {parseError}
            </div>
          )}
          <textarea
            value={codeText}
            onChange={(e) => handleCodeChange(e.target.value)}
            rows={14}
            spellCheck={false}
            className="w-full font-mono text-xs p-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="opacity-65">
              Changes apply live as you type when valid; click Save on this panel to persist to server.
            </span>
            <button
              type="button"
              onClick={formatAndApply}
              className="px-3 py-1.5 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 font-medium"
            >
              Format {mode.toUpperCase()}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
