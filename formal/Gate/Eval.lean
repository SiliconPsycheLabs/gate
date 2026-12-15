import Gate.Table
/-
The decision: `Gate._answer` and `Gate.answer` of gate_table/v4/engine.py, for the modelled subset.

A check returns `.ok asks` (it lets the value through, with the reasons of the lines that send it to a person, in the
order the engine appends them to its `asks` list) or `.error stop` (the action does not pass: `deny` with the fixed
reason, or `crash` when the engine raises, which the manager records as a table that cannot be read).
-/
namespace Gate

inductive Stop where
  | deny (r : String)
  | crash (name : String)
  deriving Inhabited, Repr

abbrev Res := Except Stop (List String)

def lookup (kvs : List (String × JVal)) (k : String) : Option JVal :=
  (kvs.find? (fun p => p.1 == k)).map (·.2)

/-! ### Text operators -/

def isInfix : List Char → List Char → Bool
  | p, [] => p.isEmpty
  | p, c :: s => p.isPrefixOf (c :: s) || isInfix p s

/-- `_wild`: `*` is any run of characters (newlines included), nothing else is special; the whole text must match. -/
def glob : List Char → List Char → Bool
  | [], s => s.isEmpty
  | '*' :: p, s => glob p s || (match s with
      | [] => false
      | _ :: s' => glob ('*' :: p) s')
  | _ :: _, [] => false
  | c :: p, d :: s => c == d && glob p s
termination_by p s => p.length + s.length

def textHit (op : Op) (s o : String) : Bool :=
  match op with
  | .equals | .isIn => s == o
  | .startsWith => o.toList.isPrefixOf s.toList
  | .endsWith => o.toList.isSuffixOf s.toList
  | .contains => isInfix o.toList s.toList
  | .wildcard => glob o.toList s.toList

/-- `operands`: sets expanded into their texts. -/
def expand (t : Table) (ops : List Operand) : List Operand :=
  ops.flatMap (fun x => match x with
    | .set n => (((t.sets.find? (·.1 == n)).map (·.2)).getD []).map Operand.text
    | x => [x])

def isEqOp (op : Op) : Bool := op == .equals || op == .isIn

def isList (o : Oracle) (v : JVal) : Operand → Bool
  | .list n => o.listed n v
  | _ => false

def litHit (v : JVal) : Operand → Bool
  | .lit l => same l v           -- as itself, numbers by value (4.21.0)
  | _ => false

def textOpHit (op : Op) (s : String) (f : String → String) : Operand → Bool
  | .text p => textHit op (f s) (f p)
  | _ => false

/-- `matches`: whether one line's matcher holds for a value; none when it cannot be read (an `expr`). -/
def matchOne (o : Oracle) (t : Table) (m : Matcher) (v : JVal) (exact : Bool) : Option Bool :=
  match m with
  | .expr src => o.expr src v
  | .min b => some (match v.num? with | some n => numLe b n | none => false)
  | .max b => some (match v.num? with | some n => numLe n b | none => false)
  | .text op ops =>
    if isEqOp op && ops.any (isList o v) then some true
    else match v with
      | .str s => some ((expand t ops).any (textOpHit op s (fun x => if exact then x else o.fold x)))
      | _ => some (isEqOp op && (expand t ops).any (litHit v))

/-- `_lines`: the first line that matches decides. -/
def lines (o : Oracle) (t : Table) (ls : List Line) (v : JVal) (at_ : String) (exact : Bool) : Res :=
  go ls 1
where
  go : List Line → Nat → Res
    | [], _ => .error (.deny s!"{at_}: no line allows this value")
    | l :: rest, i =>
      match matchOne o t l.matcher v (l.exact.getD exact) with
      | none => .error (.deny s!"{at_}: line {i} cannot be read on this value")
      | some false => go rest (i + 1)
      | some true =>
        match l.word with
        | .allow => .ok []
        | .ask => .ok [match l.els with
            | some e => s!"{at_}: {e}"
            | none => s!"{at_}: a person confirms (line {i})"]
        | .deny => .error (.deny (match l.els with
            | some e => s!"{at_}: {e}"
            | none => s!"{at_}: denied by line {i}"))

/-! ### Field checks -/

def typeOk (v : JVal) : String → Bool
  | "null" => match v with | .null => true | _ => false
  | "number" => v.isNum
  | "integer" => match v with | .int _ => true | _ => false
  | "string" => v.isStr
  | "boolean" => match v with | .bool _ => true | _ => false
  | "object" => match v with | .obj _ => true | _ => false
  | _ => false

def failIf (b : Bool) (r : String) : Option String := if b then some r else none

/-- `_check`: the field's format checks, in the engine's order; some reason when one fails. -/
def check (o : Oracle) (v : JVal) (c : Checks) (at_ : String) : Option String :=
  let typeR : Option (Option String) :=      -- some none: null allowed by the type, no other check applies
    match c.types with
    | some ts =>
      if !ts.any (typeOk v) then some (some s!"{at_}: must be {" or ".intercalate ts}")
      else match v with | .null => some none | _ => none
    | none => none
  match typeR with
  | some r => r
  | none =>
    let strR : Option String :=
      match v with
      | .str s =>
        failIf (match c.minLength with | some n => s.length < n | none => false)
            s!"{at_}: at least {c.minLength.getD 0} characters"
        <|> failIf (match c.maxLength with | some n => s.length > n | none => false)
            s!"{at_}: at most {c.maxLength.getD 0} characters"
        <|> c.strOpaque.findSome? (fun p => (o.strCheck p.1 p.2 s).map (fun tail => s!"{at_}: {tail}"))
      | _ => failIf c.strOnly s!"{at_}: must be text"
    strR
    <|> (match v with
         | .obj kvs => failIf ((match c.minKeys with | some n => kvs.length < n | none => false)
                              || (match c.maxKeys with | some n => kvs.length > n | none => false))
                         s!"{at_}: {kvs.length} keys, out of the number the table gives"
         | _ => none)
    <|> (match c.multipleOf with
         | some m => failIf (!v.isNum || !o.multipleOf v m) s!"{at_}: must be a multiple of {pyStr m}"
         | none => none)
    <|> (if c.anyBound then
           match v.num? with
           | none => some s!"{at_}: must be a number"
           | some n =>
             failIf ((match c.minimum with | some b => numLt n b | none => false)
                  || (match c.maximum with | some b => numLt b n | none => false)
                  || (match c.exMin with | some b => numLe n b | none => false)
                  || (match c.exMax with | some b => numLe b n | none => false))
               s!"{at_}: out of the range the table gives"
         else none)

/-- `_present`: at least one group of names present whole (a name may go inside a field: `header.authorization`). -/
def present (groups : Option (List (List String))) (v : JVal) (at_ : String) : Option String :=
  match groups with
  | none => none
  | some gs =>
    let has := fun (name : String) =>
      ((name.splitOn ".").foldl (fun cur part => cur.bind (fun x => x.get? part)) (some v)).isSome
    if gs.isEmpty || gs.any (fun g => g.all has) then none
    else some (s!"{at_}: one of these must be given: " ++ " or ".intercalate (gs.map (" + ".intercalate ·)))

/-- `unique_items`: elements compared as `json.dumps(x, sort_keys=True)`. -/
def hasDup (xs : List JVal) : Bool :=
  let cs := xs.map (canon true)
  !(cs.eraseDups.length == cs.length)

theorem sizeOf_snd_lt_obj {kvs : List (String × JVal)} {p : String × JVal} (h : p ∈ kvs) :
    sizeOf p.2 < sizeOf (JVal.obj kvs) ∧ sizeOf p.2 < 1 + sizeOf kvs := by
  have := List.sizeOf_lt_of_mem h
  cases p
  simp at *
  omega

theorem Field.sizeOf_pos (f : Field) : 0 < sizeOf f := by
  cases f; simp; omega

theorem Field.sizeOf_shapes (f : Field) : sizeOf f.shapes < sizeOf f := by
  cases f; simp [Field.shapes]; omega

def seqRes (a : Res) (b : Unit → Res) : Res :=
  match a with
  | .error e => .error e
  | .ok x => match b () with
    | .error e => .error e
    | .ok y => .ok (x ++ y)

/-! ### `_value` and `_object` -/

mutual
/-- `_value(v, f, at, case, asks, inside)`. -/
def value (o : Oracle) (t : Table) (v : JVal) (f : Field) (at_ : String) (exact : Bool) (inside : Bool) : Res :=
  match v, inside with
  | .arr xs, false =>
    if f.list == .no then .error (.deny s!"{at_}: a list is not accepted here")
    else if (match f.minItems with | some n => decide (xs.length < n) | none => false) then
      .error (.deny s!"{at_}: at least {f.minItems.getD 0} elements")
    else if (match f.maxItems with | some n => decide (xs.length > n) | none => false) then
      .error (.deny s!"{at_}: at most {f.maxItems.getD 0} elements")
    else if f.unique && hasDup xs then .error (.deny s!"{at_}: an element is repeated")
    else
      have : sizeOf xs < sizeOf (JVal.arr xs) := by simp
      elems o t xs f at_ exact 0
  | v, inside =>
    if f.list == .only && !inside then .error (.deny s!"{at_}: must be a list")
    else match check o v f.checks at_ with
    | some r => .error (.deny r)
    | none =>
      match f.way with
      | .any => .ok []
      | .rules => lines o t f.rules v at_ exact
      | .fields =>
        match v with
        | .obj kvs =>
          match present f.present (.obj kvs) at_ with
          | some r => .error (.deny r)
          | none =>
            have := Field.sizeOf_pos f
            seqRes (phase1 o t kvs f.fs f.other (sortStrs (kvs.map (·.1))) at_ exact)
              (fun _ => phase2 o t kvs f.fs at_ exact)
        | _ => .error (.deny s!"{at_}: an object is expected")
      | .oneOf =>
        have := Field.sizeOf_shapes f
        shapes o t v f.shapes at_ exact f.shapes.length
termination_by (sizeOf v, sizeOf f, 0)

/-- The elements of a list value, each read with the field's spec (`inside`). -/
def elems (o : Oracle) (t : Table) (xs : List JVal) (f : Field) (at_ : String) (exact : Bool) (i : Nat) : Res :=
  match xs with
  | [] => .ok []
  | x :: rest =>
    have : sizeOf x < sizeOf (x :: rest) := by simp only [List.cons.sizeOf_spec]; omega
    have : sizeOf rest < sizeOf (x :: rest) := by simp only [List.cons.sizeOf_spec]; omega
    seqRes (value o t x f s!"{at_}[{i}]" exact true) (fun _ => elems o t rest f at_ exact (i + 1))
termination_by (sizeOf xs, 0, 0)

/-- `one_of`: the first shape the value fits decides; its asks are kept. -/
def shapes (o : Oracle) (t : Table) (v : JVal) (ss : List Field) (at_ : String) (exact : Bool) (n : Nat) : Res :=
  match ss with
  | [] => .error (.deny s!"{at_}: fits none of the {n} shapes the table gives")
  | s :: rest =>
    have : sizeOf s < sizeOf (s :: rest) := by simp only [List.cons.sizeOf_spec]; omega
    have : sizeOf rest < sizeOf (s :: rest) := by simp only [List.cons.sizeOf_spec]; omega
    match value o t v s at_ (s.exact.getD exact) false with
    | .ok asks => .ok asks
    | .error _ => shapes o t v rest at_ exact n
termination_by (sizeOf v, sizeOf ss, 0)

/-- `_object`, first loop: the action's keys in sorted order (4.20.0); a key not listed goes to `other_keys`. -/
def phase1 (o : Oracle) (t : Table) (kvs : List (String × JVal)) (fs : List (String × Field)) (other : Option Field)
    (names : List String) (at_ : String) (exact : Bool) : Res :=
  match names with
  | [] => .ok []
  | n :: rest =>
    if (fs.find? (fun p => p.1 == n)).isSome then phase1 o t kvs fs other rest at_ exact
    else match other with
      | none => .error (.deny s!"{at_}: the field {n} is not in the table")
      | some g =>
        match h : kvs.find? (fun p => p.1 == n) with
        | none => phase1 o t kvs fs other rest at_ exact
        | some p =>
          have := sizeOf_snd_lt_obj (List.mem_of_find?_eq_some h)
          seqRes (value o t p.2 g s!"{at_}.{n}" (g.exact.getD exact) false)
            (fun _ => phase1 o t kvs fs other rest at_ exact)
termination_by (sizeOf (JVal.obj kvs), 0, names.length)

/-- `_object`, second loop: the table's fields in the table's order; `required`, and `else` on a refusal. -/
def phase2 (o : Oracle) (t : Table) (kvs : List (String × JVal)) (gs : List (String × Field)) (at_ : String)
    (exact : Bool) : Res :=
  match gs with
  | [] => .ok []
  | (name, g) :: rest =>
    match h : kvs.find? (fun p => p.1 == name) with
    | none =>
      if g.required then .error (.deny s!"{at_}.{name}: required and missing")
      else phase2 o t kvs rest at_ exact
    | some p =>
      have := sizeOf_snd_lt_obj (List.mem_of_find?_eq_some h)
      let r := match value o t p.2 g s!"{at_}.{name}" (g.exact.getD exact) false with
        | .error (.deny why) => .error (.deny (match g.els with
            | some e => s!"{at_}.{name}: {e}"
            | none => why))
        | r => r
      seqRes r (fun _ => phase2 o t kvs rest at_ exact)
termination_by (sizeOf (JVal.obj kvs), 0, gs.length)
end

/-! ### The table's `every_value` lines -/

mutual
/-- The texts `_every` reads, in its order: an object's keys sorted, then each value by sorted key; a list's elements
from the last (the engine's stack). -/
def texts : JVal → List String
  | .obj kvs =>
    let ks := sortStrs (kvs.map (·.1))
    ks ++ textsOf kvs ks
  | .arr xs =>
    have : sizeOf xs < sizeOf (JVal.arr xs) := by simp
    textsList xs
  | .str s => [s]
  | _ => []
termination_by v => (sizeOf v, 1, 0)

def textsOf (kvs : List (String × JVal)) : List String → List String
  | [] => []
  | k :: rest =>
    match h : kvs.find? (fun p => p.1 == k) with
    | some p =>
      have := sizeOf_snd_lt_obj (List.mem_of_find?_eq_some h)
      texts p.2 ++ textsOf kvs rest
    | none => textsOf kvs rest
termination_by ks => (sizeOf (JVal.obj kvs), 0, ks.length)

def textsList : List JVal → List String
  | [] => []
  | x :: rest =>
    have : sizeOf x < sizeOf (x :: rest) := by simp only [List.cons.sizeOf_spec]; omega
    have : sizeOf rest < sizeOf (x :: rest) := by simp only [List.cons.sizeOf_spec]; omega
    textsList rest ++ texts x          -- the last element first
termination_by xs => (sizeOf xs, 2, 0)
end

def everyLines (o : Oracle) (t : Table) (tool : String) (xs : List String) : Res :=
  go xs
where
  go : List String → Res
    | [] => .ok []
    | s :: rest =>
      match first t.every 1 s with
      | .error e => .error e
      | .ok none => go rest
      | .ok (some (i, .deny)) => .error (.deny s!"{tool}: a value of the action is denied by the table (every value, line {i})")
      | .ok (some (i, _)) =>
        match go rest with
        | .error e => .error e
        | .ok asks => .ok (s!"{tool}: a person confirms (every value, line {i})" :: asks)
  first : List Line → Nat → String → Except Stop (Option (Nat × Word))
    | [], _, _ => .ok none
    | l :: rest, i, s =>
      match matchOne o t l.matcher (.str s) (l.exact.getD t.exact) with
      | none => .error (.crash "_Unread")
      | some true => .ok (some (i, l.word))
      | some false => first rest (i + 1) s

/-! ### The tool -/

/-- Deliberately broken variants of the model, one per theorem: each switch on must make its theorem false (the
non-vacuity checks of the theorems). All switches off is the model of the engine, the one DRT runs. -/
structure Variant where
  unknownToolPasses : Bool := false       -- T1: a tool the table does not name passes
  ignoreUndeclared : Bool := false        -- T1: an argument the tool does not declare is skipped
  askBeatsDeny : Bool := false            -- T2: a tool's ask answers before the values are read
  approvalLiftsRefusal : Bool := false    -- T3: a standing approval lifts a refusal too
  looseEquality : Bool := false           -- T3: an approval compares values with Python's `==` (1 covers true)
  absentRecordPasses : Bool := false      -- T4: a record that is not there lets the action through
  openingBeforeClosing : Bool := false    -- T5: a person's opening is read before a closing
  unsortedKeys : Bool := false            -- T7: the action's keys read in the order the agent wrote them
  deriving Inhabited, Repr

def reqCheck (v : Variant) (o : Oracle) (t : Table) (tool : String) (args : List (String × JVal)) (i : Nat)
    (r : Req) : Res :=
  let at_ := s!"{tool}, requires {i}"
  let head := (tool.splitOn ",").headD ""
  match lookup args r.key with
  | none => .error (.deny s!"{at_}: the action does not name the {r.record}")
  | some k =>
    match o.record r.record k with
    | .noAnswer => .error (.deny s!"{at_}: the company's system did not answer")
    | .found (.obj rec) =>
      match r.check with
      | none => .ok []
      | some (fld, ls) =>
        match lines o t ls ((lookup rec fld).getD .null) s!"{at_}.{fld}" (r.exact.getD t.exact) with
        | .error (.deny why) => .error (.deny (match r.els with | some e => s!"{head}: {e}" | none => why))
        | x => x
    | _ =>
      if v.absentRecordPasses then .ok []
      else .error (.deny (match r.els with
        | some e => s!"{head}: {e}"
        | none => s!"{at_}: the {r.record} {pyStr k} is not in the company's records"))

def reqs (v : Variant) (o : Oracle) (t : Table) (tool : String) (args : List (String × JVal)) : List Req → Nat → Res
  | [], _ => .ok []
  | r :: rest, i => seqRes (reqCheck v o t tool args i r) (fun _ => reqs v o t tool args rest (i + 1))

def conds (o : Oracle) (tool : String) (args : List (String × JVal)) : List Cond → Nat → Res
  | [], _ => .ok []
  | c :: rest, i =>
    let why? : Option String := match o.cond tool i (.obj args) with
      | .yes => none
      | .no => some s!"{tool}: {c.els}"
      | .unread note => some (s!"{tool}: {c.els}" ++ (if note.isEmpty then "" else s!" ({note})"))
    match why? with
    | none => conds o tool args rest (i + 1)
    | some why =>
      if c.ask then seqRes (.ok [why]) (fun _ => conds o tool args rest (i + 1))
      else .error (.deny why)

inductive Outcome where
  | pass | nopass | ask
  deriving DecidableEq, Repr, Inhabited

structure Answer where
  outcome : Outcome
  reason : String
  opening : Bool := false
  handoff : Bool := false
  approval : Option Nat := none
  asked : String := ""
  deriving Inhabited, Repr, DecidableEq

def no (r : String) : Answer := { outcome := .nopass, reason := r }

/-- A closing covers an action of its tool whose arguments hold every field it names, as JSON values (4.21.0). -/
def closes (tool : String) (args : List (String × JVal)) (c : String × List (String × JVal)) : Bool :=
  c.1 == tool && c.2.all (fun p => match lookup args p.1 with | some v => same v p.2 | none => false)

/-- The names the first loop of `_object` reads: the action's keys, sorted (4.20.0). -/
def argNames (v : Variant) (td : Tool) (args : List (String × JVal)) : List String :=
  let ks := if v.unsortedKeys then args.map (·.1) else sortStrs (args.map (·.1))
  if v.ignoreUndeclared then ks.filter (fun n => (td.fields.find? (fun p => p.1 == n)).isSome) else ks

/-- Everything `_answer` reads of the action after the openings and closings: the table's lines on every value, the
tool's fields, its records, its conditions. -/
def body (v : Variant) (o : Oracle) (t : Table) (tool : String) (td : Tool) (args : List (String × JVal)) : Res :=
  seqRes (everyLines o t tool (texts (.obj args))) fun _ =>
  seqRes (match present td.present (.obj args) tool with
          | some r => .error (.deny r)
          | none => seqRes (phase1 o t args td.fields none (argNames v td args) tool t.exact)
                      (fun _ => phase2 o t args td.fields tool t.exact)) fun _ =>
  seqRes (reqs v o t tool args td.requires 1) fun _ =>
  conds o tool args td.conditions 1

/-- `Gate._answer`: `.error name` when the engine raises. -/
def answerCore (v : Variant) (o : Oracle) (t : Table) (opened : List String)
    (closings : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) :
    Except String Answer :=
  match t.tool? tool with
  | none => if v.unknownToolPasses then .ok { outcome := .pass, reason := "" }
            else .ok (no s!"the tool {tool} is not in the table")
  | some td =>
    if v.openingBeforeClosing && actionKey tool (.obj args) ∈ opened then
      .ok { outcome := .pass, reason := "", opening := true }
    else if closings.any (closes tool args) then .ok (no s!"{tool}: closed by a person")
    else if actionKey tool (.obj args) ∈ opened then .ok { outcome := .pass, reason := "", opening := true }
    else match td.closed with
    | some c => .ok (no s!"{tool}: {c}")
    | none =>
      let ask0 := match td.ask with | some a => [s!"{tool}: {a}"] | none => []
      if v.askBeatsDeny && !ask0.isEmpty then .ok { outcome := .ask, reason := ask0.headD "" }
      else
      match body v o t tool td args with
      | .error (.crash n) => .error n
      | .error (.deny r) => .ok (no r)
      | .ok asks =>
        match td.handoff with
        | some h => .ok { outcome := .ask, reason := s!"{tool}: {h}", handoff := true }
        | none =>
          match ask0 ++ asks with
          | [] => .ok { outcome := .pass, reason := "" }
          | r :: _ => .ok { outcome := .ask, reason := r }

/-- Python's `==` on JSON values, which the engine used for approvals before 4.20.0: `True == 1`, `False == 0`. -/
def looseSame : JVal → JVal → Bool
  | .bool b, .int i => (if b then 1 else 0) == i
  | .int i, .bool b => (if b then 1 else 0) == i
  | a, b => same a b

/-- An approval in force that covers the action: its tool, every field it names with a same value, and `until` still
ahead on the company's clock (no clock: an approval with an end is not in force). -/
def covers (v : Variant) (o : Oracle) (tool : String) (args : List (String × JVal)) (a : Approval) : Bool :=
  a.tool == tool
  && a.fields.all (fun p => match lookup args p.1 with
      | some x => if v.looseEquality then looseSame x p.2 else same x p.2
      | none => false)
  && (match a.untilT with
      | none => true
      | some u => match o.clock with | some n => n < u | none => false)

def firstCover (v : Variant) (o : Oracle) (tool : String) (args : List (String × JVal)) :
    List Approval → Nat → Option Nat
  | [], _ => none
  | a :: rest, i => if covers v o tool args a then some i else firstCover v o tool args rest (i + 1)

/-- `Gate.answer`: the core answer, then a person's standing yes (`approvals`) on an answer that goes to a person. -/
def answer (v : Variant) (o : Oracle) (t : Table) (opened : List String)
    (closings : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) :
    Except String Answer :=
  match answerCore v o t opened closings tool args with
  | .error n => .error n
  | .ok a =>
    if (a.outcome == .ask || (v.approvalLiftsRefusal && a.outcome == .nopass)) && !a.handoff
        && !t.approvals.isEmpty then
      match firstCover v o tool args t.approvals 1 with
      | some n => .ok { a with outcome := .pass, reason := "", approval := some n, asked := a.reason }
      | none => .ok a
    else .ok a

end Gate
