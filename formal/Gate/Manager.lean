import Gate.Eval
/-
The action manager (gate_table/manager_v4.py): the people's openings and closings for these rules, handed in with each
call. `one_shot` (the keys of exact actions opened, in order), `openers` (who opened each), `held` (an opening held by
an answer that passed and is not confirmed yet), `closings`. Nothing else: the gate keeps no memory of a session.
-/
namespace Gate

structure MState where
  opened : List String := []
  openers : List (String × String) := []
  held : List (String × String) := []
  closings : List (String × List (String × JVal)) := []
  deriving Inhabited, Repr

/-- Python dict assignment: a key already there keeps its place. -/
def dset (d : List (String × String)) (k v : String) : List (String × String) :=
  if d.any (·.1 == k) then d.map (fun p => if p.1 == k then (k, v) else p) else d ++ [(k, v)]

def dget (d : List (String × String)) (k : String) : Option String :=
  (d.find? (·.1 == k)).map (·.2)

def ddel (d : List (String × String)) (k : String) : List (String × String) :=
  d.filter (·.1 != k)

/-- `_state(_gate(table, state))`: the openers of openings still open only. -/
def MState.norm (s : MState) : MState :=
  { s with openers := s.openers.filter (fun p => p.1 ∈ s.opened) }

def reserved : List String := ["_principal", "_target", "_definition", "_credential", "_party", "_declared"]

/-- `_split`: the arguments the table reads. -/
def plain (args : List (String × JVal)) : List (String × JVal) :=
  args.filter (fun p => p.1 ∉ reserved)

structure Record where
  outcome : Outcome                 -- the engine's answer: an `ask` is recorded as not passing, with `ask`
  reason : String
  opening : Bool := false
  handoff : Bool := false
  approval : Option Nat := none
  asked : String := ""
  openedBy : String := ""
  door : String := ""
  args : List (String × JVal) := []
  deriving Inhabited, Repr

def tableReason : Parsed → String
  | .notATable => "the table is not a table of the gate version 4"
  | _ => "the table could not be read: TableError"

/-- `manager_v4.decide`. -/
def decide (o : Oracle) (p : Parsed) (tool : String) (asked : List (String × JVal)) (s : MState) : Record × MState :=
  let args := plain asked
  match p with
  | .ok t =>
    let s := s.norm
    match answer {} o t s.opened s.closings tool args with
    | .error n =>
      ({ outcome := .nopass, reason := s!"the table could not be read: {n}", door := tool, args }, s)
    | .ok a =>
      let key := actionKey tool (.obj args)
      let base : Record := { outcome := a.outcome, reason := a.reason, opening := a.opening, handoff := a.handoff,
                             approval := a.approval, asked := a.asked, door := tool, args }
      if a.outcome == .pass && a.opening && key ∈ s.opened then
        let by_ := (dget s.openers key).getD "owner"
        let s' : MState := { s with opened := s.opened.erase key, openers := ddel s.openers key,
                                    held := dset s.held key by_ }
        ({ base with openedBy := by_ }, s'.norm)
      else (base, s)
  | p => ({ outcome := .nopass, reason := tableReason p, door := tool, args }, s)

/-- What an operation that raises in the engine gives: the exception's class name. -/
abbrev MRes (α : Type) := Except String α

/-- `manager_v4.open_once`: a person opens one exact action. -/
def openOnce (o : Oracle) (p : Parsed) (tool : String) (asked : List (String × JVal)) (by_ : Option String)
    (s : MState) : MRes (Option String × MState) :=
  match p with
  | .ok t =>
    let s := s.norm
    let args := plain asked
    let passes : Bool := match answer {} o t s.opened s.closings tool args with
      | .ok a => a.outcome == .pass
      | .error _ => false
    if passes then .ok (some "the action passes already: there is nothing to open", s)
    else
      let td := t.tool? tool
      let roles := (td.bind (·.openedBy)).getD []
      if (td.bind (·.handoff)).isSome then
        .ok (some s!"opening refused: an action of {tool} is done by a person, never opened for the agent", s)
      else if (match by_ with | none => false | some b => b != "owner" && b ∉ roles) then
        .ok (some s!"opening refused: an action of {tool} is opened by {if roles.isEmpty then "the owner" else ", ".intercalate roles}", s)
      else
        let key := actionKey tool (.obj args)
        let who := match by_ with | some b => if b.isEmpty then "owner" else b | none => "owner"
        .ok (none, { s with opened := s.opened ++ [key], openers := dset s.openers key who }.norm)
  | _ => .error "TableError"

/-- `manager_v4.close`: a person closes every action of the tool whose fields hold these values. -/
def close (p : Parsed) (tool : String) (fields : JVal) (s : MState) : MRes (Option String × MState) :=
  match p with
  | .ok t =>
    let s := s.norm
    match fields with
    | .obj fs =>
      if fs.isEmpty then .ok (some "a closing names at least one field of the action", s)
      else match t.tool? tool with
      | none => .ok (some s!"the tool {tool} is not in the table", s)
      | some td =>
        let bad := fs.findSome? (fun kv =>
          match td.fields.find? (·.1 == kv.1) with
          | none => some s!"{tool}: the field {kv.1} is not in the tool's fields"
          | some (_, f) => match f.checks.types with
            | some ts => if ts.any (typeOk kv.2) then none else some s!"{tool}.{kv.1}: must be {" or ".intercalate ts}"
            | none => none)
        match bad with
        | some m => .ok (some m, s)
        | none => .ok (none, { s with closings := s.closings ++ [(tool, fs)] })
    | _ => .ok (some "a closing names at least one field of the action", s)
  | _ => .error "TableError"

/-- `manager_v4.ran`: the company's system confirms the action ran; an opening it used is spent. -/
def ran (p : Parsed) (rec : Record) (s : MState) : MRes MState :=
  if rec.outcome != .pass then .error "only an action that passed can have run"
  else match p with
  | .ok _ =>
    let s := s.norm
    let key := actionKey rec.door (.obj (plain rec.args))
    if rec.opening then
      if (dget s.held key).isNone then .error "the opening this answer used is spent or was given back: ask again"
      else .ok { s with held := ddel s.held key }
    else .ok s
  | _ => .error "TableError"

/-- `manager_v4.release`: the action did not run; an opening it held is given back. -/
def release (p : Parsed) (rec : Record) (s : MState) : MRes MState :=
  match p with
  | .ok _ =>
    let s := s.norm
    let key := actionKey rec.door (.obj (plain rec.args))
    if rec.outcome == .pass && rec.opening then
      match dget s.held key with
      | some who => .ok { s with held := ddel s.held key, opened := s.opened ++ [key],
                                 openers := dset s.openers key who }
      | none => .ok s
    else .ok s
  | _ => .error "TableError"

end Gate
