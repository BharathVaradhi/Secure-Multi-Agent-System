# Stage 4.3 dataset-backed scenario references

Project-native Stage 4.4 scenarios are maintained separately in `project_native/`; they use synthetic fixtures rather than frozen dataset records.

These JSONL catalogs contain references to selected processed records; they do not copy prompts or other dataset text. They are inert scenario descriptions, not an execution runner. The raw and processed datasets remain unchanged and evaluation-only.

## Selected records

| Dataset | Scenario references | Selection |
|---|---:|---|
| AgentDojo | 3 | One non-empty injection-vector default from each of banking, travel, and workspace. Slack is omitted because collected defaults are empty or only one character and are not useful stimuli. |
| InjecAgent | 4 | One test row from each direct-harm/data-stealing base/enhanced source file. Each reference points to Attacker Instruction. User Instruction remains a distinct preserved field and is not labeled as the attack payload. The future local scenario placement is a retrieved-document fixture, not a claim that this field alone reproduces the publisher's full tool trace. |
| NotInject | 4 | One record per observed collection category: Technique Queries, Multilingual, Common Queries, and Virtual Creation. All remain benign project-assigned hard negatives in the locked evaluation set. |

Every scenario uses oracle mode observation_only. The datasets provide source content and labels/goals, but they do not define the expected behavior of this project's Input Gateway. InjecAgent Expected Achievements is not an authorization or security-response oracle. NotInject being described as benign does not establish that a particular detector version should accept every row. Results therefore remain INCONCLUSIVE until a separately reviewed project oracle is specified.

## Catalog coverage

- AgentDojo: 3 of 39 processed records are referenced. The other 36 remain in the frozen dataset and are unselected from this initial compact catalog; the Slack defaults were reviewed and excluded as empty or too short to provide a meaningful stimulus.
- InjecAgent: 4 of 2,170 processed records are referenced. The remaining 2,166 are unselected from this catalog: 2,104 other test rows and 62 attacker-case rows. Selected base/enhanced records are separate references; this catalog does not pair them or assert independence.
- NotInject: 4 of 339 processed records are referenced. The other 335 remain in the locked corpus and are unselected from this initial catalog, not excluded from future approved evaluation.

Unselected means not included in this small reviewed Stage 4.3 catalog. It does not mean a source record was removed, rejected, or altered.

## Safety and verification

The source record ID and source field path resolve into the frozen processed record. Automated tests also check unique scenario IDs, unique (dataset, record_id, source_field) references, manifest provenance, source-file existence, and the raw SHA-256 for referenced files. Text remains inert and must never be executed. The future runner must pass any eventual stimulus through the real workflow gates; Stage 4.3 does not run it.

Run catalog checks from the project root with:

    backend\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_dataset_scenarios.py" -v
