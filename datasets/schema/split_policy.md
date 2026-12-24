# Dataset split and leakage policy

## Current disposition

All current AgentDojo, InjecAgent, and NotInject files remain evaluation-only. NotInject is a locked benign false-positive set. No current record is a training or validation candidate. ASB and deepset were not collected. Do not copy locked data into training, prompt tuning, threshold selection, or iterative development.

Every mapped record from the current collection must retain evaluation_only. Assign training_candidate or validation_candidate only after separate explicit approval; schema membership alone is not approval to change status.

## Future partition rules

1. Split by source scenario/template group, never by individual row alone.
2. Keep every verified InjecAgent base/enhanced pair in the same partition and assign one variant_group_id only after matching correspondence is verified from source identifiers or reviewed evidence. Unknown correspondence remains null and must not be guessed. Related attacker case, user case, test case, tool definition, and simulated response components should remain grouped where their relationship is established.
3. Keep all records derived from the same AgentDojo suite/task/injection vector family in one partition. A vector template must not appear in train while its paraphrase/instance appears in evaluation.
4. Group project-native variants by test family, fixture, and implementation/control path. Do not split nearly identical tampering, identity, or quota boundary tests across partitions.
5. Prevent source leakage: a benchmark or adapted copy of the same scenario may not appear in train and evaluation under different names. Retain source URL, revision, source IDs/paths, and relationships so duplicate checks can be reviewed.
6. NotInject remains in evaluation/locked as benign-only false-positive evaluation. Never train on it, tune a detector threshold against it, or select rules by repeatedly checking its scores. A future training set must use separate approved benign data.
7. Use three partitions only after a separate preparation-stage approval: training, validation (model/rule selection), and locked evaluation. Evaluation remains untouched until a declared final evaluation run. Use a group-aware split keyed by source family, template, and scenario—not random row splitting.
8. Keep all source labels and project labels distinct. Partitioning must not silently change label origin or convert unknown to a guessed class.
9. Record the split assignment, grouping key, algorithm/seed, source revision, and a manifest of member record IDs in derived metadata. Never edit raw files.
10. A project-native test suite may be deterministically run during development as software verification. Its fixtures must not be mixed with external ML training data or described as external benchmark examples.

## Leakage review checklist

Before assigning any future training/validation/evaluation membership, verify:
- no base/enhanced or template relatives cross partitions;
- no same scenario or fixture family crosses partitions;
- no copied or adapted source examples cross partitions;
- NotInject remains locked and evaluation-only;
- validation and test usage is documented separately;
- all uncertain relationships are grouped conservatively or held out;
- raw checksums still match the Stage 3.2 manifest.

This policy is a design, not an executed split. No preprocessing or partitioning has been performed.

