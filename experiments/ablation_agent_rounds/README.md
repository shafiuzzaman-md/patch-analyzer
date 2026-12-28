# Agent rounds

The records of contract synthesis for the reported contract of each vulnerability with an admitted contract, as the
tool wrote them. These runs are the reported runs; nothing was rerun.

## Results
One directory per vulnerability:
- `derive.log`: the log of contract synthesis, one line per round with its signal.
- `<synthesis directory>/agent_edit/harness_draft.c`: the initial harness.
- `<synthesis directory>/agent_edit/round<k>/harness.c`: the harness the agent submitted in round `k`.
- `<synthesis directory>/agent_edit/round<k>/edits.json`: the tool's reading of that harness against the initial one.
- `<synthesis directory>/agent_edit/round<k>/check.json`: the result of static harness validation for that round.

The history of each round (signal, detail, time) is also in `contract_synthesis/synthesis.json` of the run records in
`../../artifacts/`.
