# ConfigGhost

In the paper, `ConfigGhost` comprises three components: **Configuration Access Function Identifier (CAF Identifier)**, **Exploitable LCA Analyzer**, and **Same-Model Configuration Injection**. This repository implements the two static-analysis components that uncover latent configuration attribute (LCA) vulnerabilities in Linux-based IoT firmware:

1. **Configuration Access Function Identifier (CAF Identifier).**
   - *Candidate Component Localization (CCL)* unpacks a firmware image and locates management-facing components (HTTP services and CGI handlers), their vendor-specific shared-library dependencies, and startup/boot components.
   - *Semantic Anchor Identification (SAI)* queries an LLM over exported function symbols to identify semantically paired read/write configuration primitives.
   - *Data-Flow-Guided CAF-Family Recovery (FBLG)* constructs Function Behavior Lineage Graphs (FBLGs) via Witness-Guided Semantic Confirmation and Structure-Guided Wrapper Recovery (with the structural guard) to recover complete CAF families, including anonymous (stripped) and cross-binary wrappers.
2. **Exploitable LCA Analyzer.**
   - *Boot-Guided Persistence Confirmation (BGPC, Stage 1)* combines write-side FBLGs with the recovered boot model to filter out attributes unconditionally overwritten with immutable values during initialization.
   - *Sink-Guided Exploitability Confirmation (SGEC, Stage 2)* tracks surviving read-side CAF values to memory-corruption and command-injection sinks with sink-specific safety checks.

The third component, **Same-Model Configuration Injection** (Section III-E and Section IV-D), requires physical donor and target devices of the same model that cannot be provided with this software artifact, and is therefore outside the scope of these scripts.

> **Availability & Scope:** This GitHub repository contains only the static-analysis source code and does not include firmware images, exploit payloads, or malicious configuration files. The complete artifact archive on [Zenodo](https://zenodo.org/records/PLACEHOLDER) includes the source code, evaluation datasets, and Docker image.

---

## Repository Structure

```text
ConfigGhost/
├── README.md
├── LICENSE
├── pyproject.toml                  # Python package metadata and dependencies
├── config/
│   └── default.yaml                # Default settings for unpacking, IDA, LLM endpoint, and CAF catalog
├── catalogs/
│   └── config_functions.xlsx       # Base CAF parameter-role catalog merged with FBLG results before SGEC
├── run_caf_identifier.py           # E1: CAF Identifier (CCL, SAI, FBLG) -> Table III
├── run_caf_ablation.py             # E2: CAF Identifier ablation -> Table IV
├── run_lca_analyzer.py             # E3: Exploitable LCA Analyzer (BGPC, SGEC) -> Table V
├── run_bgpc_ablation.py            # E4: Stage 1 (BGPC) ablation -> Table VI
├── run_runtime.py                  # E5: Per-stage static-analysis runtime -> Table VII
├── run_all.py                      # End-to-end runner for E1–E5 -> Tables III–VII
└── src/configghost/
    ├── ae/                         # AE experiment orchestration, CLI wrappers, and table export
    ├── core/                       # Configuration loading, timing, and JSON/manifest helpers
    ├── firmware/                   # Unpacking, ELF inspection, candidate selection, and boot modeling (CCL)
    ├── fcaf/                       # Exported symbol extraction, multi-provider LLM API adapters, and pairing (SAI)
    ├── fblg/                       # Downward witness confirmation, upward structural guard, cross-binary FBLG
    ├── ilca/                       # Post-dominance boot-must write analysis and immutable-source check (BGPC)
    ├── taint/                      # Interprocedural def-use taint engine and sink safety checks (SGEC)
    ├── ida/                        # Headless IDA Pro entry points and Hex-Rays extractors
    ├── pipeline/                   # Dataset discovery and per-firmware execution pipelines
    ├── stages/                     # Stage adapters (extract, identify, fblg, volatility, taint)
    ├── report/                     # Workbook generators and base/FBLG catalog merging
    └── cli.py                      # `configghost` CLI entry point for individual stages
```

---

## Dataset Layout

Download `ConfigGhost-dataset` from Zenodo and arrange the two datasets described in Section IV-A as follows:

```text
ConfigGhost-dataset/
├── Cross-vendor-dataset/           # 20 device models across 19 vendors and 6 device classes (`Cross-vendor` also accepted)
└── satc-dataset/                   # 37 firmware images from 5 vendors (`SaTC` also accepted)
```

Cross-vendor results are reported per device model. SaTC results are aggregated by vendor product series (`Netgear`, `D-link`, `Totolink`, `Tenda`, `Motorola`), matching Tables III and V in the paper.

---

## Requirements & Installation

### Hardware & Operating System

All paper experiments in Section IV-A ran on an 8-core, 16-thread Intel Core i7-10700 CPU at 2.90 GHz with 16 GiB of RAM running Ubuntu 22.04.5 LTS.

### Software Dependencies

- **Python:** Python 3.10.12 or newer. Installing the package installs `openpyxl>=3.0`, `pyyaml>=6.0`, and `pyelftools>=0.30`.
- **Firmware extraction tools:** Binwalk 2.3.3, `sasquatch` (unsquashfs 4.3; the 4.5.1 package cannot extract some vendor SquashFS images), `jefferson`, `ubi_reader`, `squashfs-tools`, `mtd-utils`, `p7zip-full`, `cabextract`, `sleuthkit`, and standard archive utilities such as `gzip`, `bzip2`, `tar`, `unzip`, `cpio`, and `xz-utils`.
- **IDA Pro:** Headless IDA Pro 9.3 via `idat`. The resolver searches `ida_path` in `config/default.yaml`, then `IDAT64_PATH`, then `IDA_PATH`, then `$HOME/ida-pro-9.3`, and finally `$HOME/ida-pro-9.0`.
- **LLM API endpoint (SAI):** An LLM API endpoint (OpenAI, DeepSeek, Anthropic, Gemini, Grok, or any OpenAI-compatible Chat Completions gateway).

#### LLM Model Compatibility Note

As described in Section IV-A, the paper evaluated `GPT-5.4` at temperature `0.0`, which can be used directly when available. Given the rapid pace of model iteration, `ConfigGhost` includes a multi-provider API compatibility layer (`src/configghost/fcaf/llm_providers.py`) that supports newer OpenAI models such as `gpt-6-luna`, `gpt-6.2-sol`, and `gpt-6.2-astra`, as well as alternative LLM providers including DeepSeek (`CONFIGGHOST_LLM_PROVIDER=deepseek`, e.g., `deepseek-flash`), Anthropic Messages API (`CONFIGGHOST_LLM_PROVIDER=anthropic`), Google Gemini (`CONFIGGHOST_LLM_PROVIDER=gemini`), xAI Grok (`CONFIGGHOST_LLM_PROVIDER=grok`), and custom OpenAI-compatible gateways via `CONFIGGHOST_LLM_BASE_URL`. Substituting a different model or non-deterministic cloud API may introduce minor variance in detected counts and SAI runtime relative to the paper's `GPT-5.4` baseline while preserving qualitative trends.

### Local Setup

Run the following commands from the parent of the source directory (replace `ConfigGhost` with your checkout directory containing `pyproject.toml`):

```bash
cd ConfigGhost
python3 -m pip install -e .
```

Configure your LLM credentials before running SAI:

```bash
# Option A: Official OpenAI API (paper model: gpt-5.4; newer models such as gpt-6-luna / gpt-6.2-sol are also supported)
export CONFIGGHOST_LLM_API_KEY="sk-..."
export CONFIGGHOST_LLM_MODEL="gpt-5.4"

# Option B: Alternative official providers (e.g., DeepSeek, Anthropic, Gemini, Grok)
# export CONFIGGHOST_LLM_PROVIDER="deepseek"
# export CONFIGGHOST_LLM_API_KEY="sk-..."
# export CONFIGGHOST_LLM_MODEL="deepseek-flash"

# Optional override for any OpenAI-compatible gateway:
# export CONFIGGHOST_LLM_BASE_URL="https://api.example.com/v1"
```

`run_caf_identifier.py`, `run_caf_ablation.py` (unless `--skip-unpaired-llm` is set), and `run_all.py` probe the configured LLM endpoint before analysis and exit immediately if authentication or model lookup fails.

---

## Reproducing Paper Experiments (Tables III–VII)

Each script prints one progress line per firmware image and outputs the formatted table and Excel workbook path upon completion. Commands 2–5 read the per-image artifacts written by command 1; their `-o` flag is optional and defaults to `-i`.

```bash
# E1 (Table III): CAF Identifier (CCL, SAI, FBLG)
python3 run_caf_identifier.py -i ConfigGhost-dataset -o results

# E2 (Table IV): Ablation of CAF Identifier (runs an additional LLM-unpaired pass)
python3 run_caf_ablation.py -i results

# E3 (Table V): Exploitable LCA Analyzer (BGPC + SGEC)
python3 run_lca_analyzer.py -i results

# E4 (Table VI): Ablation of Stage 1 (BGPC)
python3 run_bgpc_ablation.py -i results

# E5 (Table VII): Per-stage static-analysis runtime
python3 run_runtime.py -i results

# Run E1–E5 sequentially and generate one combined workbook
python3 run_all.py -i ConfigGhost-dataset -o results
```

### Script-to-Table Mapping

| Script | Paper Table & Reported Columns | Workbook Output |
| :--- | :--- | :--- |
| `run_caf_identifier.py` | Table III: `Read Det.`, `Write Det.` | `results/caf_identifier.xlsx` |
| `run_caf_ablation.py` | Table IV: `Det.` (`LLM-unpaired`, `LLM-paired`, `CAF Identifier-w/o-guard`, `CAF Identifier`) | `results/caf_ablation.xlsx` |
| `run_lca_analyzer.py` | Table V: `Alerts` | `results/lca_analyzer.xlsx` |
| `run_bgpc_ablation.py` | Table VI: `Alerts w/o Stage 1`, `Alerts w/ Stage 1`, `Removed` | `results/bgpc_ablation.xlsx` |
| `run_runtime.py` | Table VII: `#Bin`, `CCL (s)`, `SAI (s)`, `FBLG (s)`, `BGPC (s)`, `SGEC (s)`, `Total (s)` | `results/runtime.xlsx` |
| `run_all.py` | Tables III–VII (combined) | `results/configghost_ae_results.xlsx` |

### Output Notes & Useful Options

- **Table VI correspondence:** `Alerts w/ Stage 1` corresponds to `Alerts` in Table V, and `Removed` corresponds to `Removed FP + Removed TP` in Table VI.
- **Table VII layout:** The cross-vendor block in `runtime.xlsx` matches Table VII in the paper. When SaTC images are included, a second block with the same columns is appended below it.
- **Per-image intermediate outputs:** Saved under `results/work/<dataset>/<device>/`, including `candidates.xlsx` (CCL), `config_pairs.xlsx` (SAI), `fblg.xlsx` / `fblg.json` (FBLG), `pruning.json` (BGPC), `vulnerabilities.json` (SGEC), and `stage_timing.json`.
- **Runtime note:** End-to-end runtime depends primarily on LLM API latency during SAI, while the program-analysis stages (FBLG, BGPC, and SGEC) remain lightweight.
- **Optional CLI flags:**
  - `--config <yaml>`: Override `config/default.yaml`.
  - `--catalog <xlsx>`: Override the base CAF catalog (`catalogs/config_functions.xlsx`) in `run_lca_analyzer.py`, `run_bgpc_ablation.py`, and `run_all.py`.
  - `--skip-unpaired-llm`: Skip the extra `LLM-unpaired` LLM query pass in `run_caf_ablation.py` / `run_all.py`.
  - `--rerun` (in `run_bgpc_ablation.py`) / `--rerun-bgpc` (in `run_all.py`): Re-run SGEC with BGPC disabled instead of using the exact alert diff saved by E3.
  - Installing the package also exposes the `configghost` CLI (`configghost extract|identify|fblg|mine|analyze|ae`) for invoking individual stages.

---

## Docker Image

A prebuilt Ubuntu 22.04 Docker image containing the runtime environment, except IDA Pro, is archived on [Zenodo](https://zenodo.org/records/PLACEHOLDER). Install IDA Pro 9.3 and Hex-Rays on the host, then mount that directory into the container. After downloading the image archive, load and run it as follows. Replace the two host paths if IDA or its user directory is installed elsewhere.

```bash
docker load -i configghost-ndss27.tar.gz

docker run --rm -it \
  -e CONFIGGHOST_LLM_API_KEY \
  -e CONFIGGHOST_LLM_MODEL=gpt-5.4 \
  -v "$HOME/ida-pro-9.3:/opt/ida" \
  -v "$HOME/.idapro:/home/ae/.idapro" \
  -v /path/to/ConfigGhost-dataset:/data/ConfigGhost-dataset:ro \
  -v "$PWD/results":/results \
  configghost:ndss27 \
  python3 run_all.py -i /data/ConfigGhost-dataset -o /results
```

`$HOME/ida-pro-9.3` must contain `idat` and `idapro.hexlic`. `$HOME/.idapro` must contain the IDA user license (`ida.reg`). The container user is `ae`, so those mounts must be readable by a non-root user. ConfigGhost finds `/opt/ida/idat` on its own, and IDA reads `/home/ae/.idapro` as that user's configuration directory. IDA is not baked into the image.

To use another supported LLM provider inside Docker, pass `-e CONFIGGHOST_LLM_PROVIDER=...` and optionally `-e CONFIGGHOST_LLM_BASE_URL=...`.

---

## Ethics & Responsible Use

This artifact is intended strictly for authorized firmware security analysis and academic reproducibility. Consistent with Section VIII of the paper, it excludes attack code, exploit payloads, and malicious configuration backups.

## License

This project is licensed under the [MIT License](LICENSE).
