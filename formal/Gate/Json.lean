/-
JSON values as the gate engine reads them (gate_table/v4/engine.py, engine 4.20.0).

Integers, floats, booleans and null are distinct kinds. A float is kept as its exact binary value
`num / 2^den` (Python `float.as_integer_ratio`, the denominator is a power of two) together with the text
Python writes for it (`repr`, which `json.dumps` also writes). NaN and infinity are outside the model.
An object is the list of its entries in the order the agent wrote them; its keys are distinct (a JSON object
read by Python). Text is a Lean `String`: Unicode scalar values, as a Python `str` without lone surrogates.
-/
namespace Gate

inductive JVal where
  | null
  | bool (b : Bool)
  | int (i : Int)
  | float (num : Int) (den : Nat) (repr : String)
  | str (s : String)
  | arr (xs : List JVal)
  | obj (kvs : List (String × JVal))
  deriving Inhabited, Repr

namespace JVal

/-- The exact value of a number, as `num / 2^den`. -/
def num? : JVal → Option (Int × Nat)
  | .int i => some (i, 0)
  | .float n k _ => some (n, k)
  | _ => none

def isStr : JVal → Bool
  | .str _ => true
  | _ => false

def isNum (v : JVal) : Bool := v.num?.isSome

/-- Python truthiness of a JSON value (`x or default`). -/
def truthy : JVal → Bool
  | .null => false
  | .bool b => b
  | .int i => i != 0
  | .float n _ _ => n != 0
  | .str s => !s.isEmpty
  | .arr xs => !xs.isEmpty
  | .obj kvs => !kvs.isEmpty

/-- `d.get(k)` on an object. -/
def get? : JVal → String → Option JVal
  | .obj kvs, k => (kvs.find? (fun p => p.1 == k)).map (·.2)
  | _, _ => none

def has (v : JVal) (k : String) : Bool := (v.get? k).isSome

def keys : JVal → List String
  | .obj kvs => kvs.map (·.1)
  | _ => []

end JVal

/-- Exact comparison of two numbers, as Python compares an int with a float. -/
def numCmp (a b : Int × Nat) : Ordering :=
  compare (a.1 * (2 : Int) ^ b.2) (b.1 * (2 : Int) ^ a.2)

def numLe (a b : Int × Nat) : Bool := numCmp a b != .gt
def numLt (a b : Int × Nat) : Bool := numCmp a b == .lt
def numEq (a b : Int × Nat) : Bool := numCmp a b == .eq

/-- `x.isidentifier()`-free key sort: Python sorts strings by code point, as Lean's `String` order. -/
def strLe (a b : String) : Bool := !(decide (b < a))

def sortStrs (xs : List String) : List String := xs.mergeSort strLe

/-- `_same` (engine 4.20.0, after the 4.21.0 fixes it is used for closings and literal operands too): equal as JSON
values. `true` is not `1`, `"500"` is not `500`, numbers by their value, objects whatever their key order. -/
def same : JVal → JVal → Bool
  | .null, .null => true
  | .bool a, .bool b => a == b
  | .int a, .int b => a == b
  | .int a, .float n k _ => numEq (a, 0) (n, k)
  | .float n k _, .int b => numEq (n, k) (b, 0)
  | .float n k _, .float m j _ => numEq (n, k) (m, j)
  | .str a, .str b => a == b
  | .arr xs, .arr ys => sameList xs ys
  | .obj as, .obj bs => as.length == bs.length && sameObj as bs bs
  | _, _ => false
where
  sameList : List JVal → List JVal → Bool
    | [], [] => true
    | x :: xs, y :: ys => same x y && sameList xs ys
    | _, _ => false
  /-- every entry of `as` has its key in `bs` with a same value (with equal lengths and distinct keys: the same key set) -/
  sameObj : List (String × JVal) → List (String × JVal) → List (String × JVal) → Bool
    | [], _, _ => true
    | (k, v) :: rest, bs, all =>
      (match findKey k all with
       | some w => same v w
       | none => false) && sameObj rest bs all
  findKey (k : String) : List (String × JVal) → Option JVal
    | [] => none
    | (k', w) :: rest => if k' == k then some w else findKey k rest

/-! ### Text written as Python writes it -/

def hex4 (n : Nat) : String :=
  let ds := Nat.toDigits 16 n
  String.ofList (List.replicate (4 - ds.length) '0' ++ ds)

/-- One character as `json.dumps` writes it inside a string. -/
def escChar (ascii : Bool) (c : Char) : String :=
  if c == '"' then "\\\""
  else if c == '\\' then "\\\\"
  else if c == '\n' then "\\n"
  else if c == '\r' then "\\r"
  else if c == '\t' then "\\t"
  else if c.toNat == 8 then "\\b"
  else if c.toNat == 12 then "\\f"
  else if c.toNat < 0x20 then "\\u" ++ hex4 c.toNat
  else if ascii && c.toNat > 0x7e then
    if c.toNat ≥ 0x10000 then
      let n := c.toNat - 0x10000
      "\\u" ++ hex4 (0xd800 + n / 0x400) ++ "\\u" ++ hex4 (0xdc00 + n % 0x400)
    else "\\u" ++ hex4 c.toNat
  else c.toString

def quote (ascii : Bool) (s : String) : String :=
  "\"" ++ String.join (s.toList.map (escChar ascii)) ++ "\""

/-- `json.dumps(v, sort_keys=True, ensure_ascii=ascii)`. -/
def canon (ascii : Bool) : JVal → String
  | .null => "null"
  | .bool b => if b then "true" else "false"
  | .int i => toString i
  | .float _ _ r => r
  | .str s => quote ascii s
  | .arr xs => "[" ++ ", ".intercalate (canonList ascii xs) ++ "]"
  | .obj kvs =>
    let items := (canonEntries ascii kvs).mergeSort (fun a b => strLe a.1 b.1)
    "{" ++ ", ".intercalate (items.map (fun p => quote ascii p.1 ++ ": " ++ p.2)) ++ "}"
where
  canonList (ascii : Bool) : List JVal → List String
    | [] => []
    | x :: xs => canon ascii x :: canonList ascii xs
  canonEntries (ascii : Bool) : List (String × JVal) → List (String × String)
    | [] => []
    | (k, v) :: rest => (k, canon ascii v) :: canonEntries ascii rest

/-- The key of an exact action, as the engine and the manager write it: `json.dumps([tool, args], sort_keys=True)`. -/
def actionKey (tool : String) (args : JVal) : String :=
  "[" ++ quote true tool ++ ", " ++ canon true args ++ "]"

/-- `str(v)` where a reason names a value (a record's key); an object or a list is written as canonical JSON (4.21.0). -/
def pyStr : JVal → String
  | .null => "None"
  | .bool b => if b then "True" else "False"
  | .int i => toString i
  | .float _ _ r => r
  | .str s => s
  | v => canon false v

end Gate
