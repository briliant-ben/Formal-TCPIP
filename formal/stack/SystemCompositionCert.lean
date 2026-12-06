/- Auto-generated & machine-checked cross-module FIFO event-bus composition certificate.
   Source SHA-256: f9d9442c3d0e391b31973e8d2078c5797f564d81d1bcbd6c24ecf795a9668d7f
-/
namespace SystemCompositionCert

set_option maxRecDepth 16384

def systemJsonSha256 : String := "f9d9442c3d0e391b31973e8d2078c5797f564d81d1bcbd6c24ecf795a9668d7f"
def nodeCount : Nat := 143
def edgeCount : Nat := 190
def maxRank : Nat := 17
def maxFanout : Nat := 3

def edges : List (Nat × Nat) := [
  (0, 84), (1, 84), (2, 84), (3, 86), (3, 87), (3, 88), (4, 88), (5, 87),
  (6, 85), (6, 88), (7, 90), (7, 92), (8, 90), (9, 90), (9, 92), (10, 91),
  (11, 89), (11, 90), (11, 92), (12, 92), (13, 92), (14, 92), (15, 92), (16, 94),
  (16, 95), (17, 94), (17, 95), (18, 95), (19, 93), (19, 95), (20, 95), (21, 98),
  (21, 99), (22, 96), (22, 99), (23, 96), (23, 97), (24, 96), (24, 98), (26, 110),
  (28, 102), (28, 108), (28, 109), (29, 102), (30, 102), (31, 102), (32, 102), (32, 110),
  (33, 103), (34, 100), (34, 101), (34, 102), (34, 104), (34, 105), (34, 106), (34, 107),
  (34, 108), (34, 109), (34, 110), (35, 111), (35, 112), (36, 111), (36, 112), (38, 112),
  (39, 114), (40, 113), (41, 123), (44, 126), (45, 119), (45, 124), (45, 125), (46, 116),
  (46, 117), (46, 124), (46, 125), (46, 126), (47, 120), (47, 123), (47, 126), (48, 119),
  (49, 119), (50, 119), (51, 119), (52, 126), (53, 115), (53, 116), (53, 117), (53, 118),
  (53, 121), (53, 122), (53, 124), (53, 125), (53, 126), (54, 123), (55, 126), (56, 128),
  (57, 127), (58, 129), (58, 130), (59, 129), (59, 130), (61, 130), (62, 131), (63, 131),
  (64, 131), (65, 134), (66, 133), (67, 132), (67, 134), (68, 136), (68, 140), (69, 140),
  (70, 140), (71, 140), (72, 140), (73, 140), (74, 140), (75, 135), (75, 136), (75, 137),
  (75, 138), (75, 139), (75, 140), (76, 140), (77, 136), (77, 140), (78, 140), (79, 136),
  (79, 140), (80, 136), (81, 142), (82, 142), (83, 141), (85, 27), (86, 27), (89, 5),
  (89, 27), (90, 27), (91, 11), (92, 32), (93, 41), (94, 42), (95, 51), (97, 24),
  (99, 32), (99, 51), (100, 0), (101, 3), (102, 1), (103, 34), (104, 39), (105, 37),
  (106, 53), (108, 31), (108, 74), (108, 75), (109, 10), (109, 23), (109, 30), (109, 66),
  (109, 83), (111, 25), (112, 32), (113, 29), (114, 28), (115, 46), (116, 56), (117, 60),
  (118, 62), (119, 63), (120, 20), (121, 47), (124, 50), (124, 74), (124, 75), (125, 19),
  (125, 23), (125, 49), (125, 66), (125, 83), (127, 48), (128, 45), (129, 43), (130, 52),
  (134, 32), (134, 51), (140, 32), (140, 51), (142, 32), (142, 51)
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
  | 10 => 7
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
  | 22 => 5
  | 23 => 3
  | 24 => 1
  | 25 => 0
  | 26 => 1
  | 27 => 0
  | 28 => 9
  | 29 => 3
  | 30 => 3
  | 31 => 3
  | 32 => 3
  | 33 => 17
  | 34 => 15
  | 35 => 5
  | 36 => 5
  | 37 => 0
  | 38 => 5
  | 39 => 11
  | 40 => 5
  | 41 => 1
  | 42 => 0
  | 43 => 0
  | 44 => 1
  | 45 => 7
  | 46 => 11
  | 47 => 7
  | 48 => 3
  | 49 => 3
  | 50 => 3
  | 51 => 3
  | 52 => 1
  | 53 => 13
  | 54 => 1
  | 55 => 1
  | 56 => 9
  | 57 => 5
  | 58 => 3
  | 59 => 3
  | 60 => 0
  | 61 => 3
  | 62 => 1
  | 63 => 1
  | 64 => 1
  | 65 => 5
  | 66 => 1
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
  | 78 => 5
  | 79 => 5
  | 80 => 1
  | 81 => 5
  | 82 => 5
  | 83 => 1
  | 84 => 0
  | 85 => 1
  | 86 => 1
  | 87 => 0
  | 88 => 0
  | 89 => 2
  | 90 => 1
  | 91 => 6
  | 92 => 4
  | 93 => 2
  | 94 => 1
  | 95 => 4
  | 96 => 0
  | 97 => 2
  | 98 => 0
  | 99 => 4
  | 100 => 2
  | 101 => 3
  | 102 => 2
  | 103 => 16
  | 104 => 12
  | 105 => 1
  | 106 => 14
  | 107 => 0
  | 108 => 6
  | 109 => 8
  | 110 => 0
  | 111 => 1
  | 112 => 4
  | 113 => 4
  | 114 => 10
  | 115 => 12
  | 116 => 10
  | 117 => 1
  | 118 => 2
  | 119 => 2
  | 120 => 6
  | 121 => 8
  | 122 => 0
  | 123 => 0
  | 124 => 6
  | 125 => 6
  | 126 => 0
  | 127 => 4
  | 128 => 8
  | 129 => 1
  | 130 => 2
  | 131 => 0
  | 132 => 0
  | 133 => 0
  | 134 => 4
  | 135 => 0
  | 136 => 0
  | 137 => 0
  | 138 => 0
  | 139 => 0
  | 140 => 4
  | 141 => 0
  | 142 => 4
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
