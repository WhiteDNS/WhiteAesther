import { useT } from "@/core/useT";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useId } from "react";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";

/** One labelled control on its own row, with a rule above it. */
export function Row({
  title,
  help,
  children,
  first,
}: {
  title: string;
  help?: string;
  children: React.ReactNode;
  first?: boolean;
}) {
  const t = useT();
  return (
    <>
      {first ? null : <Separator />}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2.5 py-4">
        <div className="flex min-w-0 flex-1 flex-col gap-1 sm:max-w-[60%]">
          <Label className="text-[13.5px]">{t(title)}</Label>
          {help ? (
            <span className="text-[13px] leading-snug text-muted-foreground">{t(help)}</span>
          ) : null}
        </div>
        <div className="max-w-full shrink-0">{children}</div>
      </div>
    </>
  );
}

export function Seg<T extends string>({
  value,
  options,
  onChange,
}: {
  value: T;
  options: Array<[T, string]>;
  onChange: (value: T) => void;
}) {
  const t = useT();
  return (
    <Tabs value={value} onValueChange={(next) => onChange(next as T)} className="max-w-full">
      <TabsList className="h-auto max-w-full flex-wrap justify-start gap-0.5">
        {options.map(([id, label]) => (
          <TabsTrigger key={id} value={id} className="px-3 py-1 text-[13px]">
            {t(label)}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  );
}

export function TextField({
  label,
  value,
  onChange,
  placeholder,
  type = "text",
  mono,
  help,
  error,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  type?: string;
  mono?: boolean;
  help?: string;
  error?: string | null;
}) {
  const t = useT();
  const inputId = useId();
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor={inputId} className="text-[13.5px]">{t(label)}</Label>
      <Input
        id={inputId}
        type={type}
        className={mono ? "font-mono" : undefined}
        value={value}
        placeholder={placeholder ? t(placeholder) : undefined}
        onChange={(event) => onChange(event.target.value)}
      />
      {/* An error comes from the engine and is already in its own language;
          only the help text we wrote is ours to translate. */}
      {error ? (
        <span dir="auto" className="text-[13px] leading-snug text-destructive">{error}</span>
      ) : help ? (
        <span className="text-[13px] leading-snug text-muted-foreground">{t(help)}</span>
      ) : null}
    </div>
  );
}

/** A number bounded by what the backend will accept, so the value cannot be saved into a rejection. */
export function NumberField({
  label,
  value,
  onChange,
  min,
  max,
  unit,
  help,
}: {
  label?: string;
  value: number;
  onChange: (value: number) => void;
  min: number;
  max: number;
  unit?: string;
  help?: string;
}) {
  const t = useT();
  return (
    <div className="flex flex-col gap-2">
      {label ? <Label className="text-[13.5px]">{t(label)}</Label> : null}
      <div className="relative">
        <Input
          type="number"
          min={min}
          max={max}
          className="tabular pe-12 font-mono"
          value={value}
          onChange={(event) => {
            const next = Number(event.target.value);
            if (Number.isFinite(next)) onChange(Math.min(max, Math.max(min, next)));
          }}
        />
        {unit ? (
          <span className="pointer-events-none absolute end-3 top-1/2 -translate-y-1/2 text-xs text-muted-foreground">
            {t(unit)}
          </span>
        ) : null}
      </div>
      {help ? (
        <span className="text-[13px] leading-snug text-muted-foreground">{t(help)}</span>
      ) : null}
    </div>
  );
}

export function RulesField({
  label,
  value,
  onChange,
  placeholder,
  help,
  invalid,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  help?: string;
  /** Entries that are not rules, shown so they are not mistaken for working ones. */
  invalid?: string[];
}) {
  const t = useT();
  const inputId = useId();
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor={inputId} className="text-[13.5px]">{t(label)}</Label>
      <Textarea
        id={inputId}
        rows={5}
        className="font-mono text-[12.5px]"
        value={value}
        placeholder={placeholder ? t(placeholder) : undefined}
        onChange={(event) => onChange(event.target.value)}
        aria-invalid={invalid && invalid.length > 0 ? true : undefined}
      />
      {invalid && invalid.length > 0 ? (
        <span role="alert" className="text-[13px] leading-snug text-destructive">
          {t("Not a rule, ignored:")} <span dir="ltr" className="font-mono">{invalid.join(", ")}</span>
        </span>
      ) : null}
      {help ? (
        <span className="text-[13px] leading-snug text-muted-foreground">{t(help)}</span>
      ) : null}
    </div>
  );
}
