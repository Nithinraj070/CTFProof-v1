import { useEffect, useMemo, useState } from "react";
import { desktopService, SELECTION_CANCELLED } from "./service";
import { canReview, classifyCounts, emptyDraft, hasDuplicateFlags, progressLabel, visibleFlags } from "./workflow";
import type { Draft, DiscoveryFile, Inventory, PolicyReview, Progress, ValidationResult } from "./types";

type Screen = "home" | "inventory" | "flags" | "advanced" | "review" | "progress" | "results";
const genericError = "The operation could not be completed. Sensitive values were not included in this message.";
const sizeText = (n: number) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
const profiles = ["text-v1","zip-strict-v1","tar-v1","gzip-single-v1","pcap-v1","pcapng-v1","pdf-text-v1","ooxml-text-v1","png-metadata-v1","jpeg-metadata-v1","gif-metadata-v1","pe-static-v1","elf-static-v1","macho-static-v1","ewf-metadata-v1"];

export default function App() {
  const [screen, setScreen] = useState<Screen>("home");
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [draft, setDraft] = useState<Draft>(emptyDraft);
  const [review, setReview] = useState<PolicyReview | null>(null);
  const [result, setResult] = useState<ValidationResult | null>(null);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [revealed, setRevealed] = useState<Set<number>>(new Set());
  const [selectedSources, setSelectedSources] = useState<Set<string>>(new Set());
  const counts = useMemo(() => inventory ? classifyCounts(inventory, draft) : null, [inventory, draft]);
  const scopeReady = canReview(inventory, draft);
  const blankFlags = draft.declared_flags.some(v => !v.trim());
  const duplicateFlags = hasDuplicateFlags(draft.declared_flags);
  const advancedIncomplete = draft.flag_formats.some(f => !f.id.trim() || !f.prefix || !f.suffix || f.max_body_bytes < 1);
  const profilesIncomplete = draft.classifications.some(c => c.disposition === "player" && c.profiles.length === 0);
  const draftReady = scopeReady && !!draft.challenge_name.trim() && !!draft.flag_declaration && !profilesIncomplete
    && !blankFlags && !duplicateFlags && !advancedIncomplete && (draft.flag_declaration !== "known" || visibleFlags(draft.declared_flags).length > 0)
    && (draft.flag_declaration !== "no_flag" || draft.declared_flags.length === 0);

  useEffect(() => {
    const clear = () => { void desktopService.reset().catch(() => undefined); };
    window.addEventListener("beforeunload", clear);
    return () => window.removeEventListener("beforeunload", clear);
  }, []);

  const clearMessage = () => { setError(""); setNotice(""); };
  const handleError = () => setError(genericError);
  async function pickFolder() {
    setBusy(true); clearMessage();
    try { await acceptInventory(await desktopService.selectFolder()); }
    catch (e) { if (!(e instanceof Error && e.message === SELECTION_CANCELLED)) handleError(); }
    finally { setBusy(false); }
  }
  async function acceptInventory(next: Inventory) {
    setInventory(next);
    setSelectedSources(new Set());
    setDraft(old => {
      const prior = new Map(old.classifications.map(c => [c.source_id, c]));
      return { ...old, classifications: next.files.map(f => ({ source_id: f.id, disposition: prior.get(f.id)?.disposition ?? "", profiles: prior.get(f.id)?.profiles ?? [] })) };
    });
    setReview(null); setResult(null); setScreen("inventory");
  }
  async function refresh() {
    setBusy(true); clearMessage();
    try { await acceptInventory(await desktopService.refresh()); setNotice("Inventory refreshed. Newly discovered files need an explicit classification."); }
    catch { handleError(); } finally { setBusy(false); }
  }
  async function openPolicy() {
    setBusy(true); clearMessage();
    try {
      if (!inventory) {
        const selected = await desktopService.selectFolder();
        setInventory(selected);
        setDraft({ ...emptyDraft(), classifications: selected.files.map(f => ({ source_id: f.id, disposition: "", profiles: [] })) });
      }
      setDraft(await desktopService.openPolicy()); setReview(null); setResult(null);
      setScreen("inventory"); setNotice("Policy loaded in memory. Review the classified paths and verify the exact scope.");
    } catch (e) {
      if (!(e instanceof Error && e.message === SELECTION_CANCELLED)) handleError();
      if (inventory) setScreen("inventory");
    }
    finally { setBusy(false); }
  }
  function classify(sourceID: string, disposition: "player" | "author") {
    setDraft(d => ({ ...d, classifications: d.classifications.map(c => c.source_id === sourceID ? { ...c, disposition, profiles: disposition === "author" ? [] : (c.profiles.length ? c.profiles : ["text-v1"]) } : c) }));
    setReview(null);
  }
  function classifyAll(disposition: "player" | "author") {
    if (!inventory) return;
    setDraft(d => ({ ...d, classifications: d.classifications.map(c => selectedSources.has(c.source_id) ? { ...c, disposition, profiles: disposition === "author" ? [] : (c.profiles.length ? c.profiles : ["text-v1"]) } : c) }));
    setSelectedSources(new Set());
    setReview(null);
  }
  function policyDraft(): Draft { return { ...draft, declared_flags: visibleFlags(draft.declared_flags) }; }
  async function reviewPolicy() {
    if (!draftReady) return;
    setBusy(true); clearMessage();
    try {
      const checked = await desktopService.reviewPolicy(policyDraft());
      setReview(checked);
      if (checked.valid) setScreen("review");
      else setError("The policy needs attention. Check classifications and required policy fields.");
    } catch { handleError(); } finally { setBusy(false); }
  }
  async function savePolicy() {
    if (!review?.valid) return;
    setBusy(true); clearMessage();
    try { if (await desktopService.savePolicy(policyDraft())) setNotice("Policy saved outside the challenge folder."); }
    catch { handleError(); } finally { setBusy(false); }
  }
  async function validate() {
    if (!review?.valid) return;
    setBusy(true); clearMessage(); setResult(null); setProgress(null); setScreen("progress");
    let stopped = false;
    const poll = async () => {
      if (stopped) return;
      try { setProgress(await desktopService.progress()); } catch { /* The final result remains authoritative. */ }
      if (!stopped) window.setTimeout(poll, 500);
    };
    void poll();
    try {
      setResult(await desktopService.validate(policyDraft()));
      stopped = true; setProgress(null); setScreen("results");
    } catch { stopped = true; setProgress(null); handleError(); setScreen("review"); }
    finally { setBusy(false); }
  }
  async function cancel() {
    if (!progress?.cancellable) return;
    try { if (await desktopService.cancel()) setNotice("Cancellation requested. Waiting for the validator to return its final status."); }
    catch { handleError(); }
  }
  async function exportReport() {
    setBusy(true); clearMessage();
    try { if (await desktopService.exportReport()) setNotice("Redacted JSON report exported."); }
    catch { handleError(); } finally { setBusy(false); }
  }
  async function reset() {
    setBusy(true);
    try { await desktopService.reset(); } catch { /* Clear local secret state even if the bridge fails. */ }
    setInventory(null); setDraft(emptyDraft()); setReview(null); setResult(null); setProgress(null);
    setRevealed(new Set()); clearMessage(); setScreen("home"); setBusy(false);
  }
  async function docs() { try { await desktopService.openDocs(); } catch { handleError(); } }
  const step = ({inventory:1,flags:2,advanced:3,review:4,progress:5,results:6,home:0} as const)[screen];
  const page = ({home:"Workspace",inventory:"Release scope",flags:"Flag declaration",advanced:"Policy settings",review:"Policy review",progress:"Validation",results:"Results"} as const)[screen];
  return <main className="app-shell">
    <aside className="rail" aria-label="Application navigation">
      <button className="brand" disabled={busy} onClick={() => setScreen("home")} aria-label="CTFProof home"><b>CTF<span>/</span>P</b><small>DESKTOP</small></button>
      <div className="rail-divider" /><span className="rail-label">WORKSPACE</span>
      <button className={screen === "home" ? "rail-link" : "rail-link active"} disabled={busy} onClick={() => setScreen(inventory ? "inventory" : "home")}><i>01</i> Challenge review</button>
      <div className="rail-status"><i className={inventory?.complete ? "status-dot good" : "status-dot"} />{inventory ? `${inventory.files.length} sources` : "No workspace"}</div>
      <div className="rail-spacer" />
      <button className="rail-link subtle" disabled={busy} onClick={() => void docs()}><i>i</i> Documentation</button>
      <footer>V2.0 <span>WINDOWS DESKTOP</span></footer>
    </aside>
    <section className="main-area">
      <header className="topbar"><div>CTFPROOF <i>/</i> <strong>{page}</strong></div><div className="top-actions"><span className="local-badge"><i /> LOCAL INSPECTION</span><button disabled={busy} aria-label="Clear this review" title="Clear this review" onClick={() => void reset()}>↺</button></div></header>
      <div className="content-wrap" key={screen}>
        {(error || notice) && <div className={error ? "notice error" : "notice"} role={error ? "alert" : "status"}>{error || notice}<button onClick={clearMessage} aria-label="Dismiss message">×</button></div>}
        {screen === "home" && <section className="home screen-enter">
          <div className="eyebrow"><i /> RELEASE SECURITY WORKBENCH <b>V1 ENGINE</b></div>
          <h1>Know what ships.<br /><em>Know what doesn’t.</em></h1>
          <p className="hero-copy">Review a challenge release locally. Classify every captured source, declare its real flags, and inspect the redacted findings from CTFProof’s Go validation engine.</p>
          <div className="home-actions"><button className="primary" disabled={busy} onClick={() => { setDraft(emptyDraft()); setInventory(null); setReview(null); setResult(null); setScreen("inventory"); void pickFolder(); }}>＋ New challenge review <span>→</span></button><button className="secondary" disabled={busy} onClick={() => void openPolicy()}>Open existing policy ↗</button></div>
          <hr /><div className="home-grid"><article><i>01</i><h2>Scope it yourself</h2><p>Every inventoried source gets an explicit player-facing or author-only disposition.</p></article><article><i>02</i><h2>Use the trusted engine</h2><p>Snapshot capture, bounded format candidates, raw-byte matching and coverage stay in Go.</p></article><article><i>03</i><h2>Keep evidence redacted</h2><p>Matched values and source snippets stay out of findings and reports.</p></article></div>
          <div className="local-note"><b>⌂</b><p><strong>Review files locally.</strong> Challenge files are never sent to a service or run by CTFProof.</p></div>
        </section>}
        {screen === "inventory" && <section className="screen-enter">
          <Wizard step="01" title="Review the release scope" text="Select a challenge folder, then classify every discovered path exactly once and choose requested inspection profiles." active={step} />
          {!inventory ? <div className="empty-state"><div>⌂</div><h2>{draft.classifications.length ? "Choose the matching challenge folder" : "Choose a challenge folder"}</h2><p>The native folder picker selects a local challenge root. Files remain unchanged; nothing is uploaded or executed.</p><button className="primary" disabled={busy} onClick={() => void pickFolder()}>Select challenge folder <span>→</span></button></div> : <>
            <div className="inventory-bar"><strong title={inventory.root}><small>ROOT</small>{inventory.root}</strong><button className="quiet" disabled={busy} onClick={() => void refresh()}>↻ Refresh inventory</button></div>
            {!inventory.complete && <div className="inline-warning"><b>Inventory incomplete.</b> Policy review is blocked until the engine returns complete coverage.</div>}
            {inventory.issues.map((issue,i) => <div className="inline-warning" key={i}><b>{issue.severity}</b> {issue.message}</div>)}
            <div className="panel"><Field label="Challenge name" value={draft.challenge_name} placeholder="Synthetic challenge title" onChange={challenge_name=>setDraft(d=>({...d,challenge_name}))}/></div>
            <div className="counts">{[[counts?.total,"DISCOVERED"],[counts?.player,"PLAYER-FACING"],[counts?.author,"AUTHOR-ONLY"],[counts?.unclassified,"UNCLASSIFIED"]].map(([value,label]) => <div key={String(label)}><b>{value ?? 0}</b><span>{label}</span></div>)}<div className="bulk"><button onClick={() => classifyAll("player")} disabled={!selectedSources.size}>Classify selected player</button><button onClick={() => classifyAll("author")} disabled={!selectedSources.size}>Classify selected author-only</button></div></div>
            <div className="file-list" role="table" aria-label="Discovered challenge files"><div className="file-head" role="row"><span>SELECT</span><span>RELATIVE PATH</span><span>SIZE</span><span>CLASSIFICATION</span></div>
              {inventory.files.map(f=><FileRow key={f.id} file={f} profiles={draft.classifications.find(c=>c.source_id===f.id)?.profiles ?? []} onProfilesChange={selected=>{setDraft(d=>({...d,classifications:d.classifications.map(c=>c.source_id===f.id?{...c,profiles:selected}:c)}));setReview(null);}} selected={selectedSources.has(f.id)} onSelect={checked=>setSelectedSources(s=>{const n=new Set(s);checked?n.add(f.id):n.delete(f.id);return n;})} value={draft.classifications.find(c=>c.source_id===f.id)?.disposition ?? ""} onChange={value=>classify(f.id,value)} />)}
              {!inventory.files.length && <p className="table-empty">No files were discovered in this folder.</p>}
            </div>
            <div className="scope-note"><b>Requested profiles are not active parsers yet.</b> The V2 engine can identify candidates and run bounded raw-byte flag matching; format-specific inspection remains incomplete until its isolation and handler gates pass.</div>
            <ActionBar text={scopeReady && draft.challenge_name.trim() ? "Every discovered path has a disposition." : "Name the challenge and classify every source."} back={undefined} next="Continue to flags" disabled={!scopeReady||!draft.challenge_name.trim()} onNext={()=>setScreen("flags")} />
          </>}
        </section>}
        {screen === "flags" && <section className="screen-enter">
          <Wizard step="02" title="Declare the challenge flags" text="Choose whether the challenge has known flags or explicitly confirm that it has none. Only exact owner-entered values are scanned." active={step} />
          <div className="panel"><div className="panel-title"><div><small>DECLARED FLAGS</small><h2>What are the actual flags?</h2></div><span className="sensitive">● SENSITIVE INPUT</span></div><p className="muted">Values stay in temporary app memory. They are not saved to browser storage or included in application messages.</p>
            <div className="toggle declaration-choice" role="group" aria-label="Flag declaration"><button aria-pressed={draft.flag_declaration==="known"} className={draft.flag_declaration==="known"?"selected":""} onClick={()=>setDraft(d=>({...d,flag_declaration:"known"}))}>Known flags</button><button aria-pressed={draft.flag_declaration==="no_flag"} className={draft.flag_declaration==="no_flag"?"selected":""} onClick={()=>setDraft(d=>({...d,flag_declaration:"no_flag",declared_flags:[]}))}>I confirm there are no flags</button></div>
            {draft.flag_declaration === "known" && <>
              {draft.declared_flags.map((value,i)=><div className="flag-row" key={i}><label className="sr-only" htmlFor={`flag-${i}`}>Declared flag ${i+1}</label><input id={`flag-${i}`} type={revealed.has(i)?"text":"password"} autoComplete="off" spellCheck={false} value={value} placeholder="Enter exact flag value" onChange={e=>setDraft(d=>({...d,declared_flags:d.declared_flags.map((v,n)=>n===i?e.target.value:v)}))}/><button className="quiet" aria-pressed={revealed.has(i)} onClick={()=>setRevealed(s=>{const n=new Set(s);n.has(i)?n.delete(i):n.add(i);return n;})}>{revealed.has(i)?"Hide":"Reveal"}</button><button className="remove" aria-label={`Remove declared flag ${i+1}`} onClick={()=>{setDraft(d=>({...d,declared_flags:d.declared_flags.filter((_,n)=>n!==i)}));setRevealed(new Set());}}>×</button></div>)}
              <button className="add-row" onClick={()=>setDraft(d=>({...d,declared_flags:[...d.declared_flags,""]}))}>＋ Add a declared flag</button>
            </>}
            {blankFlags && <p className="field-error">Complete or remove the empty flag field.</p>}{duplicateFlags && <p className="field-error">Duplicate flag entries are not allowed.</p>}
            {draft.flag_declaration === "no_flag" && <div className="hint"><b>!</b><span>No declared values will be scanned. This does not make format coverage complete or grant release eligibility.</span></div>}
          </div>
          <div className="scope-note"><b>Raw-byte matching is a separate channel.</b> It can find exact declared byte representations in arbitrary binary surroundings. A no-match result does not establish that the file format was inspected.</div>
          <ActionBar back="← Back to scope" onBack={()=>setScreen("inventory")} next="Advanced settings" disabled={!draft.flag_declaration||blankFlags||duplicateFlags||(draft.flag_declaration==="known"&&!visibleFlags(draft.declared_flags).length)} onNext={()=>setScreen("advanced")} />
        </section>}
        {screen === "advanced" && <section className="screen-enter">
          <Wizard step="03" title="Advanced policy settings" text="Add bounded literal flag formats as candidate patterns. This V2 workflow has no exception or suppression mechanism." active={step} />
          <section className="panel"><div className="panel-title"><div><small>OPTIONAL CANDIDATES</small><h2>Literal flag formats</h2></div><span className="count-chip">{draft.flag_formats.length} / 16</span></div><p className="muted">Only bounded literal prefixes and suffixes are supported. Matches are warning-level candidates.</p>
            {draft.flag_formats.map((f,i)=><div className="format-row" key={i}><Field label="ID" value={f.id} placeholder="ctf-v1" onChange={id=>setDraft(d=>({...d,flag_formats:d.flag_formats.map((x,n)=>n===i?{...x,id}:x)}))}/><Field label="Prefix" value={f.prefix} placeholder="CTF{" onChange={prefix=>setDraft(d=>({...d,flag_formats:d.flag_formats.map((x,n)=>n===i?{...x,prefix}:x)}))}/><Field label="Suffix" value={f.suffix} placeholder="}" onChange={suffix=>setDraft(d=>({...d,flag_formats:d.flag_formats.map((x,n)=>n===i?{...x,suffix}:x)}))}/><Field label="Body bytes" type="number" value={String(f.max_body_bytes)} onChange={v=>setDraft(d=>({...d,flag_formats:d.flag_formats.map((x,n)=>n===i?{...x,max_body_bytes:Number(v)}:x)}))}/><button className="remove" onClick={()=>setDraft(d=>({...d,flag_formats:d.flag_formats.filter((_,n)=>n!==i)}))} aria-label={`Remove format ${i+1}`}>×</button></div>)}
            <button className="add-row" disabled={draft.flag_formats.length>=16} onClick={()=>setDraft(d=>({...d,flag_formats:[...d.flag_formats,{id:"",prefix:"",suffix:"",max_body_bytes:64}]}))}>＋ Add literal format</button>
          </section>
          {advancedIncomplete && <p className="field-error">Complete or remove each configured format row.</p>}
          <ActionBar back="← Back to flags" onBack={()=>setScreen("flags")} next={busy?"Reviewing…":"Review policy"} disabled={!draftReady||busy} onNext={()=>void reviewPolicy()} />
        </section>}
        {screen === "review" && <section className="screen-enter">
          <Wizard step="04" title="Review and validate" text="The Go policy parser validates the versioned ctfproof.inspection/v2 schema and exact captured scope." active={step} />
          <div className="review-banner"><b>{review?.valid?"✓":"!"}</b><div><small>POLICY REVIEW</small><h2>{review?.valid?"Policy matches this inventory":"Policy needs correction"}</h2><p>{review?.valid?"The challenge folder is unchanged by policy generation. Save elsewhere or validate in memory.":"Return to the relevant step and correct the policy draft."}</p></div></div>
          <div className="review-counts"><Metric value={review?.player_count??counts?.player??0} label="PLAYER-FACING"/><Metric value={review?.author_count??counts?.author??0} label="AUTHOR-ONLY"/><Metric value={review?.declared_flag_count??visibleFlags(draft.declared_flags).length} label="DECLARED FLAGS"/><Metric value={draft.flag_formats.length} label="FORMATS"/><Metric value={draft.classifications.reduce((total,c)=>total+c.profiles.length,0)} label="REQUESTED PROFILES"/></div>
          <div className="review-detail"><span>CHALLENGE</span><b>{draft.challenge_name}</b><span>POLICY LOCATION</span><b>Outside the challenge directory</b><span>INSPECTION</span><b>Raw-byte scan plus inactive requested format profiles</b></div>
          <div className="scope-note"><b>Author-only files are excluded.</b> They are not described as scanned or clean; this validation result does not package files.</div>
          <div className="action-bar"><button className="back" onClick={()=>setScreen("advanced")}>← Edit policy</button><div><button className="secondary" disabled={!review?.valid||busy} onClick={()=>void savePolicy()}>Save policy elsewhere ↗</button><button className="primary" disabled={!review?.valid||busy} onClick={()=>void validate()}>Validate challenge →</button></div></div>
        </section>}
        {screen === "progress" && <section className="progress-screen screen-enter" aria-live="polite"><div className="scan-mark"><i/><i/><i/></div><small>LOCAL VALIDATION</small><h1>Inspecting the release.</h1><p>The Go V2 engine is capturing, identifying and scanning the declared snapshot.</p><div className="stages">{["Secure snapshot capture","Bounded format identification","Raw-byte declared-flag scan"].map((label,i)=><div key={label}><i className={progressLabel(progress)===label?"current":""}/>{label}<small>{String(i+1).padStart(2,"0")}</small></div>)}</div><b className="stage-current">{progressLabel(progress)}</b>{progress?.cancellable&&<button className="quiet" onClick={()=>void cancel()}>Request safe cancellation</button>}<small className="no-percent">No percentage is shown because the validator does not report one.</small></section>}
        {screen === "results" && result && <section className="screen-enter">
          <div className="result-head"><div><small>V2 INSPECTION RESULT</small><h1>{result.raw_byte_scan_complete?"Raw-byte scan complete.":"Inspection incomplete."}</h1><p>{result.coverage_complete?"Every requested format profile completed.":"Raw-byte scanning is a separate channel. Requested format-specific inspection is incomplete."}</p></div><div className="stamp">NOT ELIGIBLE</div></div>
          <div className="status-grid"><Status label="RAW-BYTE SCAN" value={result.raw_byte_scan_complete?"COMPLETE":"INCOMPLETE"} ok={result.raw_byte_scan_complete} detail={result.raw_byte_scan_complete?"Declared byte representations scanned":"Scan stopped or failed"}/><Status label="FORMAT COVERAGE" value={result.coverage_complete?"COMPLETE":"INCOMPLETE"} ok={result.coverage_complete} detail={result.coverage_complete?"Requested format profiles completed":"Format profiles are inactive or incomplete"}/><Status label="RELEASE ELIGIBILITY" value="BLOCKED" ok={false} detail="No V2 format handler is active; release eligibility stays false"/></div>
          <div className="metrics"><Metric value={result.sources.length} label="SOURCES IN SCOPE"/><Metric value={result.sources.filter(s=>s.disposition==="author-only").length} label="AUTHOR-ONLY EXCLUDED"/><Metric value={result.sources.filter(s=>s.raw_byte_scan==="fully-inspected").length} label="RAW SCANNED"/><Metric value={result.sources.flatMap(s=>s.candidates).length} label="FORMAT CANDIDATES"/><Metric value={result.sources.flatMap(s=>s.profiles).filter(p=>p.disposition!=="fully-inspected").length} label="INACTIVE / INCOMPLETE PROFILES"/></div>
          {result.error_code&&<div className="inline-warning"><b>Inspection stopped safely.</b> Code: {result.error_code}</div>}
          <section className="findings"><div className="section-head"><div><small>REDACTED BYTE EVIDENCE</small><h2>Findings</h2></div><button className="secondary" disabled={busy} onClick={()=>void exportReport()}>Export redacted JSON ↓</button></div>
            {result.findings.map((f,i)=><Finding key={f.rule_id+f.path+f.offset+i} severity={f.severity} code={f.rule_id} message={f.evidence} path={`${f.path} · ${f.channel} · byte ${f.offset} (${f.length} bytes)`}/>)}
            {!result.findings.length&&<p className="empty-findings">No exact declared byte representation was found. Format-specific coverage remains incomplete.</p>}
          </section>
          <section className="dispositions"><div className="section-head"><div><small>SCOPE AND CHANNEL ACCOUNTING</small><h2>Per-source inspection state</h2></div></div>{result.sources.map((s,i)=><div key={s.source_id+i}><b className={`disposition-tag ${s.disposition}`}>{s.disposition.toUpperCase()}</b><span>{s.path}</span><small>Raw-byte scan: {s.raw_byte_scan} · candidates: {s.candidates.map(c=>`${c.format} (${c.confidence})`).join(", ")||"none identified"}</small>{s.profiles.map(p=><small key={p.version}>{p.version}: {p.disposition} · {p.reason_code}</small>)}</div>)}</section>
          <div className="results-footer"><p>CTFProof scans only the declared scope. Raw-byte matching does not establish format coverage or release eligibility.</p><div><button className="secondary" onClick={()=>setScreen("review")}>Back to review</button><button className="primary" onClick={()=>void reset()}>Start new review →</button></div></div>
        </section>}
      </div>
      {screen!=="home"&&screen!=="results"&&<footer className="bottom-bar">LOCAL ONLY　·　NO CHALLENGE EXECUTION　·　FORMAT PARSERS INACTIVE <span>{step? `STEP ${String(step).padStart(2,"0")} / 04`:""}</span></footer>}
    </section>
  </main>;
}

function Wizard({step,title,text,active}:{step:string;title:string;text:string;active:number}) {
  return <header className="wizard"><b>{step}<span>{[1,2,3,4].map(n=><i className={n<=active?"on":""} key={n}/>)}</span></b><div><small>GUIDED REVIEW</small><h1>{title}</h1><p>{text}</p></div></header>;
}
function FileRow({file,value,profiles:selectedProfiles,selected,onSelect,onChange,onProfilesChange}:{file:DiscoveryFile;value:string;profiles:string[];selected:boolean;onSelect:(v:boolean)=>void;onChange:(v:"player"|"author")=>void;onProfilesChange:(v:string[])=>void}) {
  const ext=file.path.split("/").pop()?.split(".").pop()??"file";
  return <div className="file-row" role="row"><input className="source-check" type="checkbox" checked={selected} onChange={e=>onSelect(e.target.checked)} aria-label={`Select ${file.path} for bulk classification`}/><div className="path-cell"><i>{ext.length<8?ext.toUpperCase():"FILE"}</i><div><strong title={file.path}>{file.path}</strong>{file.candidates.map((candidate,i)=><small key={i}>Candidate: {candidate.format} · {candidate.confidence} · parser inactive</small>)}{file.warnings.map((w,i)=><small key={`w${i}`}>⚠ {w}</small>)}{value==="player"&&<label className="profile-select"><span>Requested inspection profiles</span><select multiple value={selectedProfiles} onChange={e=>onProfilesChange(Array.from(e.currentTarget.selectedOptions,option=>option.value))} aria-label={`Requested inspection profiles for ${file.path}`}>{profiles.map(profile=><option key={profile} value={profile}>{profile}</option>)}</select></label>}</div></div><span>{sizeText(file.size)}</span><div className="toggle" role="group" aria-label={`Classification for ${file.path}`}><button aria-pressed={value==="player"} className={value==="player"?"selected":""} onClick={()=>onChange("player")}>Player-facing</button><button aria-pressed={value==="author"} className={value==="author"?"author":""} onClick={()=>onChange("author")}>Author-only</button></div></div>;
}
function Field({label,value,onChange,placeholder,type="text"}:{label:string;value:string;onChange:(v:string)=>void;placeholder?:string;type?:string}) { return <label className="field"><span>{label}</span><input type={type} min={type==="number"?1:undefined} value={value} placeholder={placeholder} autoComplete="off" onChange={e=>onChange(e.target.value)}/></label>; }
function ActionBar({text,back,onBack,next,disabled,onNext}:{text?:string;back?:string;onBack?:()=>void;next:string;disabled:boolean;onNext:()=>void}) { return <div className="action-bar"><div>{back&&<button className="back" onClick={onBack}>{back}</button>}{text&&<span>{text}</span>}</div><button className="primary" disabled={disabled} onClick={onNext}>{next} <span>→</span></button></div>; }
function Metric({value,label}:{value:number;label:string}) { return <div className="metric"><b>{value.toLocaleString()}</b><span>{label}</span></div>; }
function Status({label,value,ok,detail}:{label:string;value:string;ok:boolean;detail:string}) { return <div className={ok?"status ok":"status"}><small>{label}</small><b>{value}</b><span>{detail}</span></div>; }
function Finding({severity,code,message,path,line}:{severity:string;code:string;message:string;path?:string;line?:number}) { return <article className={`finding ${severity.toLowerCase()}`}><b>{severity.toUpperCase()}</b><div><strong>{code}</strong><p>{message}</p>{path&&<small>{path}{line?` · line ${line}`:""}</small>}</div></article>; }
