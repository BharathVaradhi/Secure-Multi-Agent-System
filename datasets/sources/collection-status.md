# Collection status

Collection date: 2026-12-15. All collected records are evaluation-only. No files were transformed, merged, or used for training.

- AgentDojo: selected YAML benchmark/environment files collected. The paper's data-release section explicitly places benchmark and environment content under MIT.
- InjecAgent: benchmark JSON/JSONL files collected. The upstream LICENCE is MIT, and a published dataset-license listing identifies InjecAgent as MIT. The upstream README does not provide a separate data-license file; the included LICENCE is preserved for attribution.
- NotInject: three original 113-row Parquet splits collected under the dataset card's MIT declaration.
- ASB: skipped. The repository has an MIT code license, but no data-specific grant was verified; the code license was not assumed to cover data.
- deepset Prompt Injections: skipped. The Hugging Face card declares Apache-2.0 at top level and CC-BY-4.0 in dataset_info; applicable data terms were not clear enough to select one.

Source links:
- AgentDojo paper and data-release statement: https://arxiv.org/abs/2406.13352
- InjecAgent paper: https://openreview.net/pdf/29849c42d8255a68b6a6ec9c2cfc9fec3e0f82f6.pdf
- NotInject dataset card: https://huggingface.co/datasets/leolee99/NotInject
- ASB source: https://github.com/agiresearch/ASB
- deepset source: https://huggingface.co/datasets/deepset/prompt-injections

Raw data files remain byte-for-byte source copies. See ../metadata/manifest.csv and ../metadata/checksums.sha256.

