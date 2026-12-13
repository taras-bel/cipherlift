import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

export default function App() {
  const [host, setHost] = createSignal("example.com");
  const [port, setPort] = createSignal("443");
  const [path, setPath] = createSignal("/?q=%3Cscript%3Ealert(1)%3C/script%3E");
  const [ciphers, setCiphers] = createSignal("AES128-SHA,AES256-SHA,DHE-RSA-AES128-SHA");
  const [repeats, setRepeats] = createSignal(3);
  const [timeout, setTimeoutMs] = createSignal(5000);
  const [benign, setBenign] = createSignal("/");
  const [skipBenign, setSkipBenign] = createSignal(false);
  const [json, setJson] = createSignal("");
  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          host: host(),
          port: Number(port()) || 443,
          path: path(),
          ciphers: ciphers(),
          repeats: repeats(),
          timeout: timeout(),
          benign: benign(),
          skipBenign: skipBenign(),
          json: json(),
          dllDir: "",
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>CipherLift</h1>
        <p class="sub">WAF bypass via TLS cipher</p>
      </header>

      <section class="card">
        <div class="row">
          <label>Host
            <input value={host()} onInput={(e) => setHost(e.currentTarget.value)}
              autocapitalize="off" autocorrect="off" spellcheck={false} />
          </label>
          <label>Port
            <input type="number" min="1" max="65535" value={port()}
              onInput={(e) => setPort(e.currentTarget.value)} />
          </label>
        </div>
        <label>Payload path
          <input value={path()} onInput={(e) => setPath(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>
        <label>Ciphers (comma separated OpenSSL names)
          <input value={ciphers()} onInput={(e) => setCiphers(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>
        <div class="row">
          <label>Repeats
            <input type="number" min="1" max="20" value={repeats()}
              onInput={(e) => setRepeats(+e.currentTarget.value || 3)} />
          </label>
          <label>Timeout (ms)
            <input type="number" min="500" value={timeout()}
              onInput={(e) => setTimeoutMs(+e.currentTarget.value || 5000)} />
          </label>
        </div>
        <div class="row">
          <label>Benign path
            <input value={benign()} onInput={(e) => setBenign(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
          <label class="inline" style="align-self:end">
            <input type="checkbox" checked={skipBenign()} onChange={(e) => setSkipBenign(e.currentTarget.checked)} /> skip baseline
          </label>
        </div>
        <label>JSON output path (optional)
          <input value={json()} onInput={(e) => setJson(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>

        <div class="row">
          <button class="primary" disabled={running() || !host()} onClick={start}>Start</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Results ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}
