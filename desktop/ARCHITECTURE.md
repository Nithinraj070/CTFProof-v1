# Desktop architecture

CTFProof Desktop targets Windows AMD64 with Wails v3.1.0, React and WebView2. The nested Go module uses a local reference to the root module. Its package path is inside the root's internal import boundary, so Desktop can reuse the engine without adding Wails to the CLI's vendor tree.

The native host loads bundled frontend assets and registers one workspace service. The service owns the folder selected through the native dialog, the discovery result, and the last redacted report. It accepts typed policy fields, not source file contents or arbitrary file operations. Policy generation serializes YAML and checks it through the existing exposure policy parser. The normal validation path keeps policy bytes in memory.

Discovery uses bounded metadata under the secure Windows root. Before it inspects a release, validation checks observable identity and metadata against discovery and captures the authoritative bytes through verified handles. This catches observed changes. It cannot prove that file contents were unchanged if an edit preserves all compared metadata, or provide an atomic directory snapshot. The captured bytes are the basis for all scanning and reporting.

The desktop executable dispatches the same manifest, exposure and archive worker modes before constructing a Wails window. The existing Job Object limits, bounded worker protocols, capture and policy bindings, ten detectors, and coverage and eligibility rules still apply. The UI reports the result of that engine, and exports its redacted JSON.

The production host serves local assets, restricts the Wails runtime request origin, and does not opt into external content, the development asset proxy, or Wails server mode. The official docs open in the system browser via a fixed host action. These are application boundaries, not OS network isolation or a guarantee against inspection of a running process by a sufficiently privileged user.
