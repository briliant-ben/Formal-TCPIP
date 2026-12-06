/- Auto-generated & machine-checked cross-module FIFO event-bus composition certificate.
   Source SHA-256: 88a5bb6b8c4c3621f6a7090bc462a3731d646352d75aae838062745f96a22655
-/
namespace SystemCompositionCert

set_option maxRecDepth 16384

def systemJsonSha256 : String := "88a5bb6b8c4c3621f6a7090bc462a3731d646352d75aae838062745f96a22655"
def nodeCount : Nat := 139
def edgeCount : Nat := 186
def maxRank : Nat := 15
def maxFanout : Nat := 3

def edges : List (Nat × Nat) := [
  (0, 82), (1, 82), (2, 82), (3, 84), (3, 85), (3, 86), (4, 86), (5, 85),
  (6, 83), (6, 86), (7, 88), (7, 89), (8, 88), (9, 88), (9, 89), (10, 87),
  (10, 88), (10, 89), (11, 89), (12, 89), (13, 89), (14, 89), (15, 91), (15, 92),
  (16, 91), (16, 92), (17, 92), (18, 90), (18, 92), (19, 92), (20, 95), (20, 96),
  (21, 93), (21, 96), (22, 93), (22, 94), (23, 93), (23, 95), (25, 106), (27, 99),
  (27, 104), (27, 105), (28, 99), (29, 99), (30, 99), (31, 99), (31, 106), (32, 97),
  (32, 98), (32, 99), (32, 100), (32, 101), (32, 102), (32, 103), (32, 104), (32, 105),
  (32, 106), (33, 107), (33, 108), (34, 107), (34, 108), (36, 108), (37, 110), (38, 109),
  (39, 119), (42, 122), (43, 115), (43, 120), (43, 121), (44, 112), (44, 113), (44, 120),
  (44, 121), (44, 122), (45, 116), (45, 119), (45, 122), (46, 115), (47, 115), (48, 115),
  (49, 115), (50, 122), (51, 111), (51, 112), (51, 113), (51, 114), (51, 117), (51, 118),
  (51, 120), (51, 121), (51, 122), (52, 119), (53, 122), (54, 124), (55, 123), (56, 125),
  (56, 126), (57, 125), (57, 126), (59, 126), (60, 127), (61, 127), (62, 127), (63, 130),
  (64, 129), (65, 128), (65, 130), (66, 132), (66, 136), (67, 136), (68, 136), (69, 136),
  (70, 136), (71, 136), (72, 136), (73, 131), (73, 132), (73, 133), (73, 134), (73, 135),
  (73, 136), (74, 136), (75, 132), (75, 136), (76, 136), (77, 132), (77, 136), (78, 132),
  (79, 138), (80, 138), (81, 137), (83, 26), (84, 26), (87, 5), (87, 26), (88, 26),
  (89, 31), (90, 39), (91, 40), (92, 49), (94, 23), (96, 31), (96, 49), (97, 0),
  (98, 3), (99, 1), (100, 37), (101, 35), (102, 51), (104, 30), (104, 72), (104, 73),
  (105, 10), (105, 22), (105, 29), (105, 64), (105, 81), (107, 24), (108, 31), (109, 28),
  (110, 27), (111, 44), (112, 54), (113, 58), (114, 60), (115, 61), (116, 19), (117, 45),
  (120, 48), (120, 72), (120, 73), (121, 18), (121, 22), (121, 47), (121, 64), (121, 81),
  (123, 46), (124, 43), (125, 41), (126, 50), (130, 31), (130, 49), (136, 31), (136, 49),
  (138, 31), (138, 49)
]

def rankOf : Nat → Nat
  | 0 => 1
  | 1 => 1
  | 2 => 1
  | 3 => 2
  | 4 => 1
  | 5 => 1
  | 6 => 2
  | 7 => 5
  | 8 => 2
  | 9 => 5
  | 10 => 5
  | 11 => 5
  | 12 => 5
  | 13 => 5
  | 14 => 5
  | 15 => 5
  | 16 => 5
  | 17 => 5
  | 18 => 5
  | 19 => 5
  | 20 => 5
  | 21 => 5
  | 22 => 3
  | 23 => 1
  | 24 => 0
  | 25 => 1
  | 26 => 0
  | 27 => 7
  | 28 => 3
  | 29 => 3
  | 30 => 3
  | 31 => 3
  | 32 => 15
  | 33 => 5
  | 34 => 5
  | 35 => 0
  | 36 => 5
  | 37 => 9
  | 38 => 5
  | 39 => 1
  | 40 => 0
  | 41 => 0
  | 42 => 1
  | 43 => 7
  | 44 => 11
  | 45 => 7
  | 46 => 3
  | 47 => 3
  | 48 => 3
  | 49 => 3
  | 50 => 1
  | 51 => 13
  | 52 => 1
  | 53 => 1
  | 54 => 9
  | 55 => 5
  | 56 => 3
  | 57 => 3
  | 58 => 0
  | 59 => 3
  | 60 => 1
  | 61 => 1
  | 62 => 1
  | 63 => 5
  | 64 => 1
  | 65 => 5
  | 66 => 5
  | 67 => 5
  | 68 => 5
  | 69 => 5
  | 70 => 5
  | 71 => 5
  | 72 => 5
  | 73 => 5
  | 74 => 5
  | 75 => 5
  | 76 => 5
  | 77 => 5
  | 78 => 1
  | 79 => 5
  | 80 => 5
  | 81 => 1
  | 82 => 0
  | 83 => 1
  | 84 => 1
  | 85 => 0
  | 86 => 0
  | 87 => 2
  | 88 => 1
  | 89 => 4
  | 90 => 2
  | 91 => 1
  | 92 => 4
  | 93 => 0
  | 94 => 2
  | 95 => 0
  | 96 => 4
  | 97 => 2
  | 98 => 3
  | 99 => 2
  | 100 => 10
  | 101 => 1
  | 102 => 14
  | 103 => 0
  | 104 => 6
  | 105 => 6
  | 106 => 0
  | 107 => 1
  | 108 => 4
  | 109 => 4
  | 110 => 8
  | 111 => 12
  | 112 => 10
  | 113 => 1
  | 114 => 2
  | 115 => 2
  | 116 => 6
  | 117 => 8
  | 118 => 0
  | 119 => 0
  | 120 => 6
  | 121 => 6
  | 122 => 0
  | 123 => 4
  | 124 => 8
  | 125 => 1
  | 126 => 2
  | 127 => 0
  | 128 => 0
  | 129 => 0
  | 130 => 4
  | 131 => 0
  | 132 => 0
  | 133 => 0
  | 134 => 0
  | 135 => 0
  | 136 => 4
  | 137 => 0
  | 138 => 4
  | _ => 0

inductive NonEmptyPath (E : List (Nat × Nat)) : Nat → Nat → Nat → Prop where
  | single {u v : Nat} : (u, v) ∈ E → NonEmptyPath E u v 1
  | cons {u w v n : Nat} : (u, w) ∈ E → NonEmptyPath E w v n → NonEmptyPath E u v (n + 1)

theorem path_rank_bound (E : List (Nat × Nat)) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    {u v n : Nat} (hPath : NonEmptyPath E u v n) :
    rank v + n ≤ rank u := by
  induction hPath with
  | single hMem => exact hStrict _ hMem
  | cons hMem _ ih =>
    have hEdge := hStrict _ hMem
    dsimp only at hEdge
    omega

theorem acyclic_of_strict_rank (E : List (Nat × Nat)) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1) :
    ∀ u n, ¬ NonEmptyPath E u u n := by
  intro u n hCycle
  have hBound := path_rank_bound E rank hStrict hCycle
  cases hCycle with
  | single _ => omega
  | cons _ _ => omega

theorem path_len_le_maxRank (E : List (Nat × Nat)) (rank : Nat → Nat) (maxR : Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    (hTop : ∀ w, rank w ≤ maxR)
    {u v n : Nat} (hPath : NonEmptyPath E u v n) :
    n ≤ maxR := by
  have hBound := path_rank_bound E rank hStrict hPath
  have hU := hTop u
  omega

def weight (B r : Nat) : Nat := (B + 1) ^ r

def busPotential (B : Nat) (rank : Nat → Nat) : List Nat → Nat
  | [] => 0
  | u :: rest => weight B (rank u) + busPotential B rank rest

theorem busPotential_append (B : Nat) (rank : Nat → Nat) (xs ys : List Nat) :
    busPotential B rank (xs ++ ys) = busPotential B rank xs + busPotential B rank ys := by
  induction xs with
  | nil => simp [busPotential]
  | cons x xs ih => simp [busPotential, ih, Nat.add_assoc]

theorem busPotential_children_le (B : Nat) (rank : Nat → Nat) (r : Nat) (children : List Nat)
    (hKids : ∀ v ∈ children, rank v < r) :
    busPotential B rank children ≤ children.length * (B + 1) ^ (r - 1) := by
  induction children with
  | nil => simp [busPotential]
  | cons c cs ih =>
    have hc : rank c < r := hKids c (by simp)
    have hPow : (B + 1) ^ rank c ≤ (B + 1) ^ (r - 1) :=
      Nat.pow_le_pow_right (Nat.succ_pos B) (by omega)
    have hRest := ih (fun v hv => hKids v (by simp [hv]))
    simp only [busPotential, weight, List.length_cons]
    have hMul : (cs.length + 1) * (B + 1) ^ (r - 1) =
        (B + 1) ^ (r - 1) + cs.length * (B + 1) ^ (r - 1) := by
      rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
    omega

theorem busPotential_children_lt (B : Nat) (rank : Nat → Nat) (r : Nat) (children : List Nat)
    (hLen : children.length ≤ B)
    (hKids : ∀ v ∈ children, rank v < r) :
    busPotential B rank children < weight B r := by
  cases children with
  | nil =>
    simp [busPotential, weight]
    exact Nat.pow_pos (Nat.succ_pos B)
  | cons c cs =>
    have hc : rank c < r := hKids c (by simp)
    have hSub : r = (r - 1) + 1 := by omega
    have hLe := busPotential_children_le B rank r (c :: cs) hKids
    have hBasePos : 1 ≤ (B + 1) ^ (r - 1) := Nat.pow_pos (Nat.succ_pos B)
    have hLenLt : (c :: cs).length ≤ B := hLen
    have hProd : (c :: cs).length * (B + 1) ^ (r - 1) ≤ B * (B + 1) ^ (r - 1) :=
      Nat.mul_le_mul_right _ hLenLt
    have hStep : B * (B + 1) ^ (r - 1) < (B + 1) * (B + 1) ^ (r - 1) := by
      rw [Nat.add_mul, Nat.one_mul]
      omega
    have hWeight : (B + 1) * (B + 1) ^ (r - 1) = weight B r := by
      calc
        (B + 1) * (B + 1) ^ (r - 1) = (B + 1) ^ (r - 1) * (B + 1) := Nat.mul_comm _ _
        _ = (B + 1) ^ ((r - 1) + 1) := rfl
        _ = weight B r := by rw [← hSub]; rfl
    omega

inductive BusStep (E : List (Nat × Nat)) (B : Nat) : List Nat → List Nat → Prop where
  | pop {u : Nat} {rest children : List Nat} :
      children.length ≤ B →
      (∀ v ∈ children, (u, v) ∈ E) →
      BusStep E B (u :: rest) (rest ++ children)

theorem bus_step_potential_lt (E : List (Nat × Nat)) (B : Nat) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    {q q' : List Nat} (hStep : BusStep E B q q') :
    busPotential B rank q' < busPotential B rank q := by
  cases hStep with
  | @pop u rest children hLen hEdges =>
    rw [busPotential_append]
    simp only [busPotential]
    have hKids : ∀ v ∈ children, rank v < rank u := fun v hv => hStrict (u, v) (hEdges v hv)
    have hLt := busPotential_children_lt B rank (rank u) children hLen hKids
    omega

inductive BusDrains (E : List (Nat × Nat)) (B : Nat) : List Nat → Prop where
  | empty : BusDrains E B []
  | step {u : Nat} {rest : List Nat} :
      (∀ q', BusStep E B (u :: rest) q' → BusDrains E B q') →
      BusDrains E B (u :: rest)

theorem bus_drain_terminates (E : List (Nat × Nat)) (B : Nat) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1) (q0 : List Nat) :
    BusDrains E B q0 := by
  have hGen : ∀ k q, busPotential B rank q = k → BusDrains E B q := by
    intro k
    induction k using Nat.strongRecOn with
    | ind k ih =>
      intro q hEq
      cases q with
      | nil => exact BusDrains.empty
      | cons u rest =>
        apply BusDrains.step
        intro q' hStep
        have hLt := bus_step_potential_lt E B rank hStrict hStep
        exact ih (busPotential B rank q') (by omega) q' rfl
  exact hGen (busPotential B rank q0) q0 rfl

theorem tcpip_edges_strict_rank :
    edges.all (fun e => decide (rankOf e.2 < rankOf e.1)) = true := by
  decide +kernel

theorem tcpip_ranks_bounded :
    (List.range nodeCount).all (fun u => decide (rankOf u ≤ maxRank)) = true := by
  decide +kernel

theorem tcpip_strict_rank_prop : ∀ e ∈ edges, rankOf e.2 < rankOf e.1 := by
  intro e hMem
  exact of_decide_eq_true (List.all_eq_true.mp tcpip_edges_strict_rank e hMem)

theorem tcpip_bus_acyclic : ∀ u n, ¬ NonEmptyPath edges u u n :=
  acyclic_of_strict_rank edges rankOf tcpip_strict_rank_prop

theorem tcpip_bus_cascade_depth_bounded :
    ∀ u v n, u < nodeCount → NonEmptyPath edges u v n → n ≤ maxRank := by
  intro u v n _ hPath
  have hBound := path_rank_bound edges rankOf tcpip_strict_rank_prop hPath
  have hNodes : rankOf u ≤ maxRank := by
    have huMem : u ∈ List.range nodeCount := List.mem_range.mpr ‹u < nodeCount›
    exact of_decide_eq_true (List.all_eq_true.mp tcpip_ranks_bounded u huMem)
  omega

theorem tcpip_fifo_bus_terminates (q0 : List Nat) :
    BusDrains edges maxFanout q0 :=
  bus_drain_terminates edges maxFanout rankOf tcpip_strict_rank_prop q0

end SystemCompositionCert

#print axioms SystemCompositionCert.tcpip_bus_acyclic
#print axioms SystemCompositionCert.tcpip_bus_cascade_depth_bounded
#print axioms SystemCompositionCert.tcpip_fifo_bus_terminates
