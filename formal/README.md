# A formal model of the gate's decision core

This folder holds a second, independent description of what the gate decides: a model of its decision core written in
[Lean 4](https://lean-lang.org), a language in which a computer checks every step of a proof. On that model we prove
the properties the gate promises. A program then runs the compiled model and the Python engine of this repository
(`gate_table/`) on the same inputs, and compares every answer.

The method is the one AWS used for the Cedar authorization language: an executable model, proofs on the model, and
differential random testing that ties the model to the code that runs (Disselkoen et al., *How We Built Cedar: A
Verification-Guided Approach*, arXiv 2407.01688, 2024).

## What is modelled

The decision of one action against one table, and the person's operations around it:

- reading a table and refusing it whole when anything in it is written wrong;
- tools, fields (nested objects, lists, `required`, `other_keys`, `one_of`, `present_one_of`), lines that `allow`,
  `deny` or `ask`, with `equals`, `starts_with`, `ends_with`, `contains`, `wildcard`, `in`, `min` and `max`, sets of
  texts and the company's own lists;
- the field checks on types, lengths, numbers, list sizes and object sizes;
- the table's lines on every value of an action;
- a tool's `closed`, `ask`, `handoff`, `opened_by`, `requires` (the company's records), conditions, `watch` and `undo`;
- standing approvals (`approvals`, with `until` read on the company's clock);
- a person's openings and closings, and the manager's state around them (`decide`, `open_once`, `close`, `ran`,
  `release`);
- the order of the answers, and the fixed reason of every answer, written exactly as the engine writes it.

JSON values are modelled exactly: integers, floats, true, false and null are different values (`1` is not `true`,
`"500"` is not `500`), a number is compared by its value (`100` is `100.0`), and the order of an object's keys carries
no meaning.

## What is proven

Every theorem is checked by Lean with no step left open, and uses only Lean's three standard axioms.

1. **Closed by default.** A tool the table does not name, an argument the tool does not declare, and a value no line
   of its field matches do not pass, unless a person opened that exact action.
2. **A refusal wins.** A refusal anywhere in an action (a table-wide line, a field, a record, a condition) wins over
   every request to ask a person; the rules pass an action only when nothing asked; a request to ask wins over a pass.
3. **A standing approval lifts only a question.** It never turns a refusal into a pass, never lets an agent do what
   only a person may do (`handoff`), and covers only the values a person approved, compared as JSON values: an
   approval of `1` never covers `true`.
4. **Fail closed.** A table that cannot be read lets nothing through and changes no state. A required record that is
   not there, a company system that does not answer, a record that is not an object, or an action that does not name
   the record: nothing passes. A line passes a value only when it matches it, so a check that cannot be read never lets
   a value through; a condition that does not hold or cannot be read refuses, or asks when it says so.
5. **Taking back is immediate.** A closing applies to the very next action it names, before any opening. Without its
   opening, the rules alone decide the next identical call. An action that passes by an opening spends it. With an
   approval taken out of the table, the answer is the rules' own.
6. **Nothing is changed.** The action is recorded as the agent wrote it, and a text never matches a value that is not
   a text.
7. **The order of keys does not matter.** The answer and its reason do not depend on the order in which the agent
   wrote its arguments.
8. **Determinism** holds by construction: the model is a function of the table, the action, the state and the
   company's answers.

For each of 1 to 5 and 7, the model also carries a deliberately broken variant (for example, an approval that lifts a
refusal, or keys read in the order they were written), and a check shows that the same statement fails on it. No
theorem is true by accident.

## What is trusted, not proven

Some checks are treated as given functions, assumed to be deterministic and to ignore the order of an object's keys:
CEL expressions (conditions and `expr` lines), regular expressions (`pattern`), the standard formats, `as_integer`,
`as_number`, `multiple_of`, letter-case folding, and the answers of the company's own system (its records, lists and
clock). The theorems hold whatever these answer. In differential testing their answers come from the engine's own
code, so everything around them is compared.

## What is not covered

`bind`, `last_good`, `result` and `result_conditions`, `moves` and `plans`, `message`, the readers of the earlier
table format, the SDK and any hosted service. A table that uses them is reported as outside the model and never
decided by it. The name of the error inside "the table could not be read: ..." is not modelled. Table reading runs but
is not proven to terminate. The order of keys is proven for an action's own arguments; inside nested objects it is
covered by differential testing only.

## The proof covers the model; differential testing is the link

A proof is about the model, not about the Python code. What ties the two is `drt.py`: it generates random tables,
company answers and sequences of decisions, openings, closings and confirmations, runs them through the engine of this
repository and through the compiled model, and compares every step: outcome, reason, opening, handoff, approval, the
person's messages and the state. Every disagreement is a defect in one of the two. Building the model this way found
seven defects in the engine, fixed in version 4.21.0 (see the changelog); since then the two agree on every case
tried.

A proof that the gate follows its table is not a proof that an agent is safe or that a table is right: a rule written
too wide still lets through what it opens.

## Build and run

Install Lean with [elan](https://github.com/leanprover/elan); the toolchain is pinned in `lean-toolchain`. The project
uses Lean's core library only.

    cd formal
    lake build                                   # the model, every proof, and the `drt` executable

`lake build` fails if any proof breaks. Then, from the same folder, with this repository's Python requirements
installed:

    python drt.py --gen wide --cases 100000 --out drt_wide.jsonl

It prints the count of cases, decisions and disagreements per batch, and writes one line per batch to the output file,
with every disagreement in full (its seed and its input), so a case can be replayed.

## Files

| File | What it holds |
|---|---|
| `Gate/Json.lean` | JSON values, equality as JSON values, canonical JSON text |
| `Gate/Table.lean` | the table, read and validated |
| `Gate/Eval.lean` | the decision of one action |
| `Gate/Manager.lean` | the state of openings and closings, and the operations on it |
| `Gate/Theorems.lean`, `Gate/KeyOrder.lean` | the theorems |
| `Gate/NonVacuity.lean` | the broken variants and the cases on which the theorems fail for them |
| `Main.lean` | the `drt` executable: cases in, the model's answers out |
| `drt.py` | the generators, the engine's run and the comparison |
