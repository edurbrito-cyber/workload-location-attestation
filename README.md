# Workload location attestation

Can an independent assessor check where a particular AI workload ran, and for how long the evidence supports that conclusion?

This repository accompanies *Witnessing AI Execution: Location Assurance for Datacentre Workloads* by Eduardo Brito and Noa Zilberman. It contains the research prototype and offline analyses developed during ERA’s Frontier AI Security Residency.

## Run the offline example

On Linux x86-64, use CPython 3.12 with venv, GNU Make and GCC. The lock file pins the tested wheels for this platform. Once installed, the demo and tests run locally without a GPU or radios.

```sh
git clone https://github.com/edurbrito-cyber/workload-location-attestation.git
cd workload-location-attestation
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
make demo
```

The example generates temporary signing keys and simulates a round with four witnesses. Each distance bound restricts where the server's radio responder might be. The assessor combines these bounds and allows for uncertainty about the physical distance from the responder to the processors.

| Finding | Interpretation in the example |
| --- | --- |
| Supported | The entire feasible processor region fits inside the approved zone. |
| Inconclusive | The evidence leaves containment unresolved. |
| Contradicted | The feasible region lies entirely outside the zone. |

These findings apply to a synthetic round. A claim about a complete workload also needs evidence tying the execution to the same hardware across the claimed interval.

## Reproduce the analyses

```sh
make test
make check-data
make figures
```

The tests cover session validation and spatial reasoning, including rejection of inconsistent evidence. They compile selected C components against mock radio interfaces. The finality tests use synthetic signed messages.

The data check reports sample counts and recomputes selected timing statistics. For example, the median time from a progress marker to a signed checkpoint was 0.377 ms across 2,604 checkpoints. Two **complete evidence renewals** took about 77 seconds each. This longer interval includes sequential measurement collection and verification. It measures the experimental workflow, so it cannot be used as the radio signal's travel time.

The plotting scripts write to `results/`. Start with `figures/evidence-latency-and-continuity.pdf` for the difference between progress and renewal, or `radio/radio-flight-time-and-marker-sensitivity.pdf` for the transceiver measurements.

The [data directory](data/) contains reduced numerical exports and labelled model sweeps. The timing series and spatial analysis draw on different sessions. Some fields record checks performed during the original experiments. This release omits the private signed archives and hardware identifiers, so it supports reanalysis of these exports only. Full vendor attestation replay requires the original evidence.

## Source guide

| Directory | Contents |
| --- | --- |
| [workload_location](workload_location/) | Session protocol, signed execution records and appraisal logic. Start with [the synthetic fixture](workload_location/synthetic.py) and [round validation](workload_location/location_session_model.py). |
| [distance_bounding](distance_bounding/) | Radio timing and clock models, containment checks and selected firmware components. |
| [analysis](analysis/) | Measurement checks and figure generation. |
| [proofs](proofs/) | Lean models of individual protocol properties under explicit assumptions. |

Two optional checks use separate toolchains. Run `make proofs` with Lean 4.15.0 and `make consensus` with Go 1.24.11 to compile the CometBFT component. Go fetches the pinned modules on its first run.

## Scope of the prototype

Physical attachment between the radio and the processors is a deployment assumption. The conclusions also depend on how well the witness positions and clocks are known, how distance errors are bounded and what movement is possible between observations. The model sweeps explore those assumptions. They do not establish continuous physical custody of a GPU.

The hardware sources are provided for inspection. Live experiments require separately provisioned identities and vendor tooling. The firmware expects the board SDK and a deployment-specific `authority.h`. The accelerator examples require CUDA or a compatible llama.cpp build with model assets. The offline checks do not flash boards or start a validator network.

## Licence

Original code is available under MIT. Original research data and authored figures are available under CC BY 4.0. See [licensing and attribution](LICENSING.md).
