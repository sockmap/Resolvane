import {
  ArrowsClockwiseIcon,
  LockKeyIcon,
  LockKeyOpenIcon,
  MagnifyingGlassIcon,
  PauseIcon,
  PlayIcon,
  WarningIcon,
  XIcon,
} from "@phosphor-icons/react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call, type Decision, type History, type RuleAction, type Status } from "./api";
import { Button, Gauge, Section } from "./ui";

const pollInterval = 3000;
const pauseSeconds = 300;

function share(part: number, whole: number): number | null {
  return whole === 0 ? null : (part / whole) * 100;
}

function verdict(decision: Decision): string {
  if (decision.blocked) return `Blocked by ${decision.rule} in ${decision.list}`;
  if (decision.allowed) return `Allowed by ${decision.rule} in ${decision.list}`;
  return "No rule matches, so it is looked up normally";
}

export function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [history, setHistory] = useState<History | null>(null);
  const [offline, setOffline] = useState("");
  const [problem, setProblem] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [nextStatus, nextHistory] = await Promise.all([call<Status>("status"), call<History>("history")]);
      setStatus(nextStatus);
      setHistory(nextHistory);
      setOffline("");
    } catch (error) {
      setOffline((error as Error).message);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), pollInterval);
    return () => clearInterval(timer);
  }, [refresh]);

  const act = async (path: string, body: object) => {
    try {
      await call(path, body);
      setProblem("");
    } catch (error) {
      setProblem((error as Error).message);
    }
    await refresh();
  };

  const paused = (status?.paused_for ?? 0) > 0;
  return (
    <div className="mx-auto max-w-6xl px-4 pb-16 sm:px-8">
      <header className="flex flex-wrap items-center justify-between gap-4 py-6">
        <div className="flex items-center gap-3">
          <img src="/logo.svg" alt="" className="size-14" />
          <div>
            <h1 className="text-2xl font-bold">Resolvane</h1>
            <p className="text-sm text-steel">Points every name the right way</p>
          </div>
        </div>
        {status && (
          <Button strong={!paused} onClick={() => void act("pause", { seconds: paused ? 0 : pauseSeconds })}>
            {paused ? <PlayIcon weight="duotone" size={20} /> : <PauseIcon weight="duotone" size={20} />}
            {paused ? `Resume blocking (${status.paused_for} s left)` : "Pause blocking for 5 minutes"}
          </Button>
        )}
      </header>
      {(offline || problem) && (
        <p role="alert" className="mb-6 flex items-center gap-2 rounded-full bg-signal px-5 py-3 text-white">
          <WarningIcon weight="duotone" size={22} className="shrink-0" />
          {offline || problem}
        </p>
      )}
      {!status && !offline && <p role="status">Reading the instruments…</p>}
      {status && (
        <main>
          <Instruments status={status} />
          <div className="grid gap-10 lg:grid-cols-2">
            <DomainCheck status={status} act={act} />
            <Servers status={status} />
            <Lists status={status} act={act} />
            {history && <Queries history={history} act={act} />}
          </div>
        </main>
      )}
    </div>
  );
}

function Instruments({ status }: { status: Status }) {
  const { total, outcomes } = status.stats;
  const cached = outcomes.cached ?? 0;
  const lookups = cached + (outcomes.forwarded ?? 0) + (outcomes.failed ?? 0);
  const active = status.upstreams.find((server) => server.healthy && server.answered > 0);
  return (
    <div className="mb-12 grid grid-cols-2 items-center justify-items-center gap-6 md:grid-cols-[1fr_1.4fr_1fr]">
      <div className="col-span-2 flex w-full justify-center md:order-2 md:col-span-1">
        <Gauge large label="Queries blocked" value={share(outcomes.blocked ?? 0, total)} max={100} unit="percent" detail={`${outcomes.blocked ?? 0} of ${total} since start`} />
      </div>
      <div className="flex w-full justify-center md:order-1">
        <Gauge label="From cache" value={share(cached, lookups)} max={100} unit="percent" detail={`${status.cache.entries} answers kept`} />
      </div>
      <div className="flex w-full justify-center md:order-3">
        <Gauge label="Last upstream reply" value={active ? active.latency_ms : null} max={200} unit="ms" detail={active ? "active server" : "nothing asked yet"} />
      </div>
    </div>
  );
}

type Act = (path: string, body: object) => Promise<void>;

function DomainCheck({ status, act }: { status: Status; act: Act }) {
  const [domain, setDomain] = useState("");
  const [answer, setAnswer] = useState("");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      setAnswer(verdict(await call<Decision>("check", { domain })));
    } catch (error) {
      setAnswer((error as Error).message);
    }
  };
  const setRule = async (action: RuleAction) => {
    await act("rules", { domain, action });
    setAnswer("");
  };
  const rules = [
    ...status.rules.allow.map((name) => ({ name, kind: "allowed" })),
    ...status.rules.block.map((name) => ({ name, kind: "blocked" })),
  ];
  return (
    <Section title="Check a domain">
      <form onSubmit={(event) => void submit(event)} className="flex flex-wrap gap-2">
        <input
          aria-label="Domain"
          required
          value={domain}
          onChange={(event) => {
            setDomain(event.target.value);
            setAnswer("");
          }}
          placeholder="ads.example.com"
          className="min-h-11 min-w-0 flex-1 basis-48 rounded-full border-2 border-ink bg-white px-5 font-mono text-sm placeholder:text-steel"
        />
        <Button type="submit">
          <MagnifyingGlassIcon weight="duotone" size={20} />
          Check
        </Button>
      </form>
      <p role="status" className="my-3 min-h-6 break-words">
        {answer}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button disabled={!domain} onClick={() => void setRule("allow")}>
          Always allow
        </Button>
        <Button strong disabled={!domain} onClick={() => void setRule("block")}>
          Always block
        </Button>
      </div>
      {rules.length > 0 && (
        <ul className="mt-4 space-y-1">
          {rules.map((rule) => (
            <li key={rule.name} className="flex items-center gap-3">
              <span className="min-w-0 flex-1 truncate font-mono text-sm">{rule.name}</span>
              <span className={rule.kind === "blocked" ? "font-bold text-signal" : "font-bold"}>{rule.kind}</span>
              <button
                type="button"
                aria-label={`Remove rule for ${rule.name}`}
                onClick={() => void act("rules", { domain: rule.name, action: "remove" })}
                className="grid size-11 place-items-center rounded-full hover:bg-haze"
              >
                <XIcon weight="duotone" size={20} />
              </button>
            </li>
          ))}
        </ul>
      )}
      {!status.rules_saved && <p className="mt-3 text-sm text-steel">Rules made here last until restart. Set rules_file to keep them.</p>}
    </Section>
  );
}

function Servers({ status }: { status: Status }) {
  return (
    <Section title="Upstream servers">
      <ul className="space-y-4">
        {status.upstreams.map((server) => (
          <li key={server.address} className="flex gap-3">
            {server.encrypted ? <LockKeyIcon weight="duotone" size={26} className="shrink-0" /> : <LockKeyOpenIcon weight="duotone" size={26} className="shrink-0 text-signal" />}
            <div className="min-w-0">
              <p className="break-all font-mono text-sm">{server.address}</p>
              <p className="text-sm text-steel">
                {server.encrypted ? "encrypted" : "not encrypted"}, {server.answered} answered, {server.failed} failed
              </p>
              {!server.healthy && <p className="text-sm font-bold text-signal">Resting after a failure: {server.last_error}</p>}
            </div>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Lists({ status, act }: { status: Status; act: Act }) {
  return (
    <Section
      title={`Lists, ${status.filter.rules.toLocaleString("en")} block rules`}
      action={
        <Button onClick={() => void act("reload", {})}>
          <ArrowsClockwiseIcon weight="duotone" size={20} />
          Reload
        </Button>
      }
    >
      {status.filter.lists.length === 0 && <p>No lists yet. Add one under blocking.lists in the config file.</p>}
      <ul className="space-y-3">
        {status.filter.lists.map((list) => (
          <li key={list.name}>
            <p className="font-bold">{list.name}</p>
            <p className="text-sm text-steel">
              {list.domains.toLocaleString("en")} domains {list.allow ? "allowed" : "blocked"}, {list.skipped} entries skipped
            </p>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Queries({ history, act }: { history: History; act: Act }) {
  return (
    <Section
      title="Recent queries"
      action={<Button onClick={() => void act("history", { enabled: !history.enabled })}>{history.enabled ? "Stop and erase" : "Start recording"}</Button>}
    >
      {!history.enabled && <p>Recording is off. Names you look up are private, so nothing is kept until you start it. It stays in memory only.</p>}
      {history.enabled && history.entries.length === 0 && <p>No queries since recording started.</p>}
      <ul tabIndex={history.entries.length > 0 ? 0 : undefined} aria-label="Recent queries" className="max-h-80 overflow-y-auto">
        {history.entries.map((entry, index) => (
          <li key={`${entry.time}-${index}`} className="flex gap-3 border-b border-steel/40 py-2 text-sm">
            <span className="min-w-0 flex-1 truncate font-mono">{entry.domain}</span>
            <span>{entry.type}</span>
            <span className={entry.outcome === "blocked" ? "font-bold text-signal" : ""}>{entry.outcome}</span>
          </li>
        ))}
      </ul>
    </Section>
  );
}
