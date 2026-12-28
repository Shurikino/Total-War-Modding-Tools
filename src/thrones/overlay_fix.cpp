// src/thrones/overlay_fix.cpp
// Movement-range overlay job fixes (job runs on a worker thread when an army is selected;
// exit waits for it). All fixes are E8 call-site patches, verified before writing and
// restored on uninstall (the DLL unloads between campaigns).
//
//  A  FUN_1158db60 : linear find per neighbour over the reachable set  -> hash lookup
//  B  FUN_11591fc0 : border tessellation                                -> skipped for huge zones
//  C  FUN_11622340 / FUN_11621fd0 / FUN_11622190 : linear finds         -> hash lookup
//
// Route arrows and "can reach" checks always use the game's own exact search (the earlier
// drag-preview shortcut, a weighted estimate, could turn reachable arrows red).

#include <windows.h>
#include <cstdint>
#include <unordered_map>
#include <cstring>
#include <cstdio>
#include <cstdlib>

#include "../common/log.h"

static constexpr uintptr_t GH = 0x10000000; // Ghidra image base

static constexpr uintptr_t FN_BUILD = 0x11622340;           // overlay mesh build
static constexpr uintptr_t FN_FIND = 0x11589C60;            // linear find, compare via FUN_10a2d320
static constexpr uintptr_t FN_FIND2 = 0x106BB3F0;           // linear find, inline 2x short compare
static constexpr uintptr_t FN_REACH = 0x1158DB60;           // reachable-set edge scan
static constexpr uintptr_t FN_BORDER = 0x11591FC0;          // border tessellation, __stdcall(1 arg)
static constexpr uintptr_t DAT_INTERIOR_COUNT = 0x1251A604; // element count of DAT_1251a600
static constexpr uintptr_t FN_CAN_REACH =
    0x10A0DF00; // bool can_reach(pf, army, cell*, ctx*), __thiscall, ret 0xC
static constexpr DWORD kHoverMaxAgeMs = 1000;
volatile LONG g_hover_gen = 0; // bumped by pathfinder.cpp on every move order (slots 0-7)
static uintptr_t g_orig_can_reach = 0;
// Zones with more interior cells than this skip border tessellation (FUN_11591fc0).
static DWORD g_border_threshold = 20000;

static uintptr_t g_base = 0;
static bool g_installed = false;
static volatile LONG g_generation = 0;
static uintptr_t g_orig_build = 0;
static uintptr_t g_orig_reach = 0;
static uintptr_t g_orig_border = 0;
static const volatile DWORD *g_interior_count = nullptr;
static volatile LONG g_border_runs = 0;
static volatile LONG g_border_skips = 0;
static volatile LONG g_rebuilds = 0;

// ---------------------------------------------------------------------------
// Hash-backed replacement for both linear finds.
// Contract (same as FUN_11589c60 and FUN_106bb3f0): pointer to the FIRST element equal to
// *key, or end. Elements are 4 bytes (two ushorts); both originals compare both halves.
// The overlay job is single-threaded (it uses non-thread-safe statics itself).
// ---------------------------------------------------------------------------
static const uint32_t *s_begin = nullptr;
static size_t s_count = 0;
static LONG s_gen = -1;
static std::unordered_map<uint32_t, uint32_t> s_idx;

static void *__cdecl fast_find(const uint32_t *begin, const uint32_t *end, const uint32_t *key) {
    const size_t count = static_cast<size_t>(end - begin);
    if (s_gen != g_generation || s_begin != begin || s_count != count) {
        s_idx.clear();
        s_idx.reserve(count);
        for (size_t i = 0; i < count; ++i)
            s_idx.emplace(begin[i], static_cast<uint32_t>(i)); // emplace keeps the first match
        s_begin = begin;
        s_count = count;
        s_gen = g_generation;
        InterlockedIncrement(&g_rebuilds);
    }
    auto it = s_idx.find(*key);
    return it == s_idx.end() ? (void *)end : (void *)(begin + it->second);
}

// Bump generation, tail-jump into the original. Args and return address untouched.
static __declspec(naked) void build_wrapper() {
    __asm {
        lock inc dword ptr [g_generation]
        jmp dword ptr [g_orig_build]
    }
}

static __declspec(naked) void reach_wrapper() {
    __asm {
        lock inc dword ptr [g_generation]
        jmp dword ptr [g_orig_reach]
    }
}

// FUN_11591fc0 is __stdcall with one argument: skipping it means "ret 4".
static __declspec(naked) void border_guard() {
    __asm {
        mov  eax, g_interior_count
        mov  eax, dword ptr [eax]
        cmp  eax, g_border_threshold
        ja   skip
        lock inc dword ptr [g_border_runs]
        jmp  dword ptr [g_orig_border]
    skip:
        lock inc dword ptr [g_border_skips]
        ret  4
    }
}
// ---------------------------------------------------------------------------
// Hover "can reach" cache. FUN_114578a0 (cursor evaluator, every frame) asks
// FUN_10a0df00 whether the selected army can reach the hovered cell. That runs a full
// path search (FUN_10a17090 -> FUN_106c0b30) every frame even with the mouse still.
// Only the bool survives FUN_10a0df00, so same inputs -> same answer.
// ---------------------------------------------------------------------------
typedef bool(__thiscall *CanReach_t)(void *pf, int army, uint32_t *cell, long ctx);

struct HoverEntry {
    bool valid;
    void *pf;
    int army;
    uint32_t cell;
    int ctx;
    LONG hgen;
    LONG ogen;
    DWORD tick;
    bool result;
    bool restoreF;
    float f[4];
};
static HoverEntry s_hover = {};

static LONG s_hCalls = 0, s_hHits = 0, s_hvRuns = 0;
static double s_hvMs = 0.0;
static double s_hOrigMs = 0.0, s_hMaxMs = 0.0;
static DWORD s_hLastReport = 0;

static double hover_qpc_ms(LONGLONG ticks) {
    static const LONGLONG freq = [] {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        return f.QuadPart;
    }();
    return static_cast<double>(ticks) * 1000.0 / static_cast<double>(freq);
}

// ---------------------------------------------------------------------------
// [SEARCH] diagnostics (log only, behaviour unchanged): which of the game's 12 route-search loops
// run while the arrow is dragged, and how many hexes each takes off its open list. Each loop has
// exactly one caller and one heap pop (FUN_106c0cd0); both CALLs are counted, then the original
// runs as before. Counts only while the arrow route (drag_b) is being computed.
// ---------------------------------------------------------------------------
static constexpr uintptr_t FN_HEAP_POP = 0x106C0CD0;
static constexpr int kLoops = 12;
static const uintptr_t kLoopFn[kLoops] = {0x106B8010, 0x106B8260, 0x106B84B0, 0x106B8700, 0x10A0E0F0, 0x10A0E360, 0x10AA3590, 0x10AA3800, 0x10B331B0, 0x10B33440, 0x10B336D0, 0x10B33920};
static volatile LONG g_inArrow = 0;   // 1 while the arrow route search runs
static LONG g_loopRuns[kLoops] = {};  // loop entries during the arrow
static LONG g_loopPops[kLoops] = {};  // hexes popped during the arrow
static uintptr_t g_loopOrig[kLoops] = {};
static uintptr_t g_popOrig = 0;

static __declspec(naked) void loop_run_0() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 0], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 0]
    }
}
static __declspec(naked) void loop_pop_0() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 0], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_1() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 4], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 4]
    }
}
static __declspec(naked) void loop_pop_1() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 4], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_2() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 8], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 8]
    }
}
static __declspec(naked) void loop_pop_2() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 8], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_3() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 12], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 12]
    }
}
static __declspec(naked) void loop_pop_3() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 12], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_pop_4() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 16], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_pop_5() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 20], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_6() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 24], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 24]
    }
}
static __declspec(naked) void loop_pop_6() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 24], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_7() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 28], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 28]
    }
}
static __declspec(naked) void loop_pop_7() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 28], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_pop_8() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 32], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_9() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 36], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 36]
    }
}
static __declspec(naked) void loop_pop_9() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 36], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_10() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 40], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 40]
    }
}
static __declspec(naked) void loop_pop_10() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 40], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

static __declspec(naked) void loop_run_11() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopRuns + 44], eax
        pop  eax
        jmp  dword ptr [g_loopOrig + 44]
    }
}
static __declspec(naked) void loop_pop_11() {
    __asm {
        push eax
        mov  eax, g_inArrow
        add  dword ptr [g_loopPops + 44], eax
        pop  eax
        jmp  dword ptr [g_popOrig]
    }
}

// ---------------------------------------------------------------------------
// Exact A* guide for the arrow route and the hover "can reach" check.
// The [SEARCH] log showed where an arrow route spends its time: one main search FUN_10a0e0f0
// (30-55k hexes) and ~50 short searches FUN_10b331b0 while the route is refined (~3k hexes
// each). The hover check uses FUN_10a0e0f0 / FUN_10a0e360. In all three loops (verified):
//   - the loop stops when it pops the one goal hex (FUN_10a0e0f0 / 10a0e360: node == *arg3;
//     FUN_10b331b0: FUN_10b670d0, node == *(goal object) = *arg3)
//   - the heuristic (FUN_10b97020, called at 106B7CAE or 10B9700A) gets that same hex as target
//   - the only expansions are FUN_106ba9f0 / 106bab30 / 106bac70 and the relax steps
//     FUN_106e4450 / 106e45b0 / 106e4710 add the step to the parent's cost (budget check aside)
//     and reopen a hex when it is reached cheaper.
// The game's heuristic is a landmass-to-landmass table (word +6 of the hex record, low 12 bits),
// the same for every hex of one landmass, so inside a landmass these searches flood in every
// direction like Dijkstra. Every step cost those expansions can add:
//   - neighbour step: stepCost[b] (graph+0x37C, 256 dwords), b = byte s of the hex record,
//     taken only if (b & mask) == mask (mask = byte at graph+0x7BC)
//   - crossing between two type-5 hexes (word +6, top nibble 5): 0x1F4 = 500
// Step type C0 costs 0 (41k steps on the map), so no "cheapest step x distance" bound exists.
// Instead, for a few landmark hexes far apart, a background thread computes the cheapest cost
// from the landmark to every hex and from every hex to the landmark, over exactly those edges
// (crossings through a hub at 500, never above the game's). By the triangle inequality,
//   cost(hex -> goal) >= d(L, goal) - d(L, hex)   and   >= d(hex, L) - d(goal, L)
// for every landmark L; the largest of these is added to the game's own value wherever that value
// equals the game's value at the goal (it is 0x7FFFFFFF everywhere in the logs). It never overestimates and it is 0 at the goal, so A* still returns the
// cheapest route: the same cost as vanilla, so the same red/yellow (equal-cost alternatives may
// be drawn along a different line). The tables are rebuilt if the map's hex data changes
// (checked at every drag start); until they are ready, searches run as vanilla.
// Switches (game folder): twdll_arrow_exact_off.txt = vanilla search,
//                         twdll_arrow_verify.txt   = run every hover check both ways, log diffs.
// ---------------------------------------------------------------------------
static constexpr uintptr_t FN_HEUR = 0x10B97020; // __thiscall(graph, int idx, int target), ret 8
typedef int(__thiscall *Heur_t)(void *graph, int idx, int target);
static uintptr_t g_orig_heur = 0;
static volatile DWORD g_guideThread = 0; // thread inside one of the three verified loops
static volatile DWORD g_guideWant = 0;   // thread of an arrow / hover check that wants it
static bool g_guideOn = true;
static bool g_guideVerify = false;
static LONG s_searchSerial = 0;

// Landmark tables for one graph (one movement type). Built once in the background.
static constexpr int kLand = 6;
static constexpr uint32_t kInf = 0xFFFFFFFFu;
struct GuideGraph {
    const char *graph;      // the game's graph object
    const uint8_t *recs;    // hex records, 8 bytes each
    uint32_t count;         // hexes
    uint8_t mask;           // graph+0x7BC at build time
    uint32_t tableSum;      // step table hash at build time
    uint32_t recsSum;       // hash of the live hex records when last compared
    uint8_t *snap;          // "cheapest ever seen" copy of the hex records; the tables are built on it
    int step[256];          // step table copy
    int off[12];            // neighbour offsets copy, [parity * 6 + dir]
    uint32_t *tab;          // per hex, 2*kLand values side by side (one cache line):
                            //   [v*12 + k]     = cheapest cost landmark k -> v (kInf: unreachable)
                            //   [v*12 + 6 + k] = cheapest cost v -> landmark k
    volatile LONG version;  // bumped whenever snap gets cheaper
    uint32_t land[kLand];
    volatile LONG state;    // 0 empty, 1 building, 2 ready, 3 failed
    LONG serial;            // search this entry was checked for
    int target;             // cached per target:
    uint32_t tF[kLand], tB[kLand];
    int targetZone;         // the game's heuristic value at the goal
    char info[200];         // step classes for the log
};
static GuideGraph s_ggs[2] = {};
static GuideGraph *s_cur = nullptr;
static HANDLE s_buildThread = nullptr;
static volatile LONG s_buildAbort = 0;
static LONG s_guideLogs = 0;
static LONG s_guideUsed = 0, s_guideCalls = 0, s_guideSample = 0, s_guideRaw = 0;
static LONG s_verifyRuns = 0, s_verifyDiffs = 0, s_verifyFloatDiffs = 0;

static uint32_t table_sum(const char *g) {
    const uint32_t *t = reinterpret_cast<const uint32_t *>(g + 0x37C);
    uint32_t s = 0;
    for (int i = 0; i < 256; ++i)
        s = s * 31 + t[i];
    return s;
}

static uint32_t recs_sum(const uint8_t *recs, uint32_t count) {
    const uint32_t *p = reinterpret_cast<const uint32_t *>(recs);
    uint32_t h = 2166136261u;
    for (size_t i = 0, n = static_cast<size_t>(count) * 2; i < n; ++i)
        h = (h ^ p[i]) * 16777619u;
    return h;
}

static inline bool is_crossing(const uint8_t *recs, uint32_t v) {
    return (*reinterpret_cast<const uint16_t *>(recs + static_cast<size_t>(v) * 8 + 6) & 0xF000) == 0x5000;
}

// Indexed binary min-heap over node ids (0..n, n = the crossing hub).
struct MinHeap {
    uint32_t *node;
    uint32_t *pos; // kInf = not in heap
    uint32_t size;
    const uint32_t *key;
};
static void heap_up(MinHeap &h, uint32_t i) {
    const uint32_t v = h.node[i];
    while (i > 0) {
        const uint32_t p = (i - 1) / 2;
        if (h.key[h.node[p]] <= h.key[v])
            break;
        h.node[i] = h.node[p];
        h.pos[h.node[i]] = i;
        i = p;
    }
    h.node[i] = v;
    h.pos[v] = i;
}
static void heap_down(MinHeap &h, uint32_t i) {
    const uint32_t v = h.node[i];
    for (;;) {
        uint32_t c = 2 * i + 1;
        if (c >= h.size)
            break;
        if (c + 1 < h.size && h.key[h.node[c + 1]] < h.key[h.node[c]])
            ++c;
        if (h.key[h.node[c]] >= h.key[v])
            break;
        h.node[i] = h.node[c];
        h.pos[h.node[i]] = i;
        i = c;
    }
    h.node[i] = v;
    h.pos[v] = i;
}
static void heap_push_or_lower(MinHeap &h, uint32_t v) {
    if (h.pos[v] == kInf) {
        h.node[h.size] = v;
        h.pos[v] = h.size;
        heap_up(h, h.size++);
    } else {
        heap_up(h, h.pos[v]);
    }
}
static uint32_t heap_pop(MinHeap &h) {
    const uint32_t v = h.node[0];
    h.pos[v] = kInf;
    if (--h.size) {
        h.node[0] = h.node[h.size];
        heap_down(h, 0);
    }
    return v;
}

// Dijkstra over the same edges the game's expansions use (FUN_106ba9f0 / 106bab30 / 106bac70),
// read from e.snap (each step at the cheapest it has been seen, see guide_check_records):
//   v -> v + off[v&1][s] costing step[b] when b = rec[v].byte[s] and (b & mask) == mask, and
//   crossings (type-5 hexes) relaxed through a hub: crossing -> hub 500, hub -> crossing 0. Every
//   real crossing link costs 500 between two type-5 hexes, so the hub only ever makes routes
//   cheaper: distances here are never above the game's, which is all the bound needs.
// reverse = distances TO src (edges walked backwards). dist has n+1 entries (n = hub).
static void dijkstra(const GuideGraph &e, uint32_t src, bool reverse, uint32_t *dist, MinHeap &h) {
    const uint32_t n = e.count, hub = n;
    for (uint32_t i = 0; i <= n; ++i) {
        dist[i] = kInf;
        h.pos[i] = kInf;
    }
    h.size = 0;
    h.key = dist;
    dist[src] = 0;
    heap_push_or_lower(h, src);
    while (h.size) {
        if ((h.size & 0xFFF) == 0 && s_buildAbort)
            return;
        const uint32_t v = heap_pop(h);
        const uint32_t dv = dist[v];
        if (v == hub) {
            const uint32_t c = reverse ? 500u : 0u;
            for (uint32_t u = 0; u < n; ++u)
                if (is_crossing(e.snap, u) && dv + c < dist[u]) {
                    dist[u] = dv + c;
                    heap_push_or_lower(h, u);
                }
            continue;
        }
        if (is_crossing(e.snap, v)) {
            const uint32_t c = reverse ? 0u : 500u;
            if (dv + c < dist[hub]) {
                dist[hub] = dv + c;
                heap_push_or_lower(h, hub);
            }
        }
        if (!reverse) {
            const uint8_t *rec = e.snap + static_cast<size_t>(v) * 8;
            const int *o = e.off + (v & 1) * 6;
            for (int s = 0; s < 6; ++s) {
                const uint8_t b = rec[s];
                if ((b & e.mask) != e.mask)
                    continue;
                const uint32_t u = v + static_cast<uint32_t>(o[s]);
                if (u >= n)
                    continue;
                const uint32_t nd = dv + static_cast<uint32_t>(e.step[b]);
                if (nd < dist[u]) {
                    dist[u] = nd;
                    heap_push_or_lower(h, u);
                }
            }
        } else {
            // Predecessors u of v: u + off[u&1][s] == v.
            for (int p = 0; p < 2; ++p)
                for (int s = 0; s < 6; ++s) {
                    const uint32_t u = v - static_cast<uint32_t>(e.off[p * 6 + s]);
                    if (u >= n || (u & 1) != static_cast<uint32_t>(p))
                        continue;
                    const uint8_t b = e.snap[static_cast<size_t>(u) * 8 + s];
                    if ((b & e.mask) != e.mask)
                        continue;
                    const uint32_t nd = dv + static_cast<uint32_t>(e.step[b]);
                    if (nd < dist[u]) {
                        dist[u] = nd;
                        heap_push_or_lower(h, u);
                    }
                }
        }
    }
}

struct BuildArgs {
    GuideGraph *e;
    uint32_t root;
};
static BuildArgs s_buildArgs = {};

// Background: pick landmarks far apart and compute both tables for each.
static DWORD build_inner(GuideGraph &e, uint32_t root, char *why, size_t whyLen) {
    __try {
        const uint32_t n = e.count;
        MinHeap h = {};
        h.node = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * (n + 1)));
        h.pos = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * (n + 1)));
        uint32_t *tmp = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * (n + 1)));
        uint32_t *minD = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * (n + 1)));
        bool okAlloc = h.node && h.pos && tmp && minD;
        if (okAlloc && !e.tab) {
            e.tab = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * 2 * kLand * (static_cast<size_t>(n) + 1)));
            okAlloc = e.tab != nullptr;
        }
        DWORD result = 0;
        if (!okAlloc) {
            strcpy_s(why, whyLen, "out of memory");
            result = 1;
        } else {
            // First landmark: the hex farthest from the root (the first target asked for).
            dijkstra(e, root, false, tmp, h);
            uint32_t best = root, bestD = 0;
            for (uint32_t v = 0; v < n; ++v)
                if (tmp[v] != kInf && tmp[v] > bestD) {
                    bestD = tmp[v];
                    best = v;
                }
            for (uint32_t v = 0; v <= n; ++v)
                minD[v] = kInf;
            for (int k = 0; k < kLand && !s_buildAbort; ++k) {
                e.land[k] = best;
                dijkstra(e, best, true, tmp, h);
                for (uint32_t v = 0; v < n; ++v)
                    e.tab[static_cast<size_t>(v) * 2 * kLand + kLand + k] = tmp[v];
                dijkstra(e, best, false, tmp, h);
                // Next landmark: the reachable hex farthest from all landmarks so far.
                bestD = 0;
                for (uint32_t v = 0; v < n; ++v) {
                    const uint32_t d = tmp[v];
                    e.tab[static_cast<size_t>(v) * 2 * kLand + k] = d;
                    if (d < minD[v])
                        minD[v] = d;
                    if (minD[v] != kInf && minD[v] > bestD) {
                        bestD = minD[v];
                        best = v;
                    }
                }
            }
            if (s_buildAbort) {
                strcpy_s(why, whyLen, "stopped");
                result = 1;
            }
        }
        free(h.node);
        free(h.pos);
        free(tmp);
        free(minD);
        return result;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        strcpy_s(why, whyLen, "memory fault while building");
        return 1;
    }
}

static DWORD WINAPI build_thread(LPVOID) {
    GuideGraph &e = *s_buildArgs.e;
    char why[64] = "";
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    const DWORD r = build_inner(e, s_buildArgs.root, why, sizeof(why));
    QueryPerformanceCounter(&t1);
    if (r == 0) {
        InterlockedExchange(&e.state, 2);
        Log("[twdll] [ARROW] exact guide READY: graph %p, %u hexes, %d landmarks, built in %.0f ms | step classes: %s",
            e.graph,
            e.count,
            kLand,
            hover_qpc_ms(t1.QuadPart - t0.QuadPart),
            e.info);
    } else {
        InterlockedExchange(&e.state, 3);
        Log("[twdll] [ARROW] exact guide OFF for graph %p: %s (vanilla search used)", e.graph, why);
    }
    return 0;
}

static void src_forget(GuideGraph &e);
static void guide_free(GuideGraph &e) {
    src_forget(e);
    free(e.tab);
    free(e.snap);
    e = GuideGraph{};
}

static void guide_stop_build() {
    if (s_buildThread) {
        InterlockedExchange(&s_buildAbort, 1);
        WaitForSingleObject(s_buildThread, 10000);
        CloseHandle(s_buildThread);
        s_buildThread = nullptr;
        InterlockedExchange(&s_buildAbort, 0);
    }
}

// Snapshot what the build needs. Plain data only (SEH). Returns a reason, or nullptr if usable.
static const char *guide_snapshot(GuideGraph &e, const char *g) {
    __try {
        e.graph = g;
        e.count = *reinterpret_cast<const uint32_t *>(g + 0xA8);
        e.recs = *reinterpret_cast<const uint8_t *const *>(g + 0xAC);
        e.mask = *reinterpret_cast<const uint8_t *>(g + 0x7BC);
        e.tableSum = table_sum(g);
        const uint32_t cap = *reinterpret_cast<const uint32_t *>(g + 0xA4);
        const uint32_t w = *reinterpret_cast<const uint32_t *>(g + 0x6C);
        std::memcpy(e.step, g + 0x37C, sizeof(e.step));
        std::memcpy(e.off, g + 0x77C, sizeof(e.off));
        if (!e.recs || w < 2 || e.count < w || e.count % w || e.count > 16000000 || cap < e.count)
            return "hex array";
        uint32_t uses[256] = {};
        for (uint32_t i = 0; i < e.count; ++i) {
            const uint8_t *rec = e.recs + static_cast<size_t>(i) * 8;
            for (int d = 0; d < 6; ++d)
                ++uses[rec[d]];
        }
        bool shown[256] = {};
        int len = 0;
        for (int k = 0; k < 12; ++k) {
            int best = -1;
            for (int b = 0; b < 256; ++b)
                if (!shown[b] && uses[b] && (b & e.mask) == e.mask && (best < 0 || e.step[b] < e.step[best]))
                    best = b;
            if (best < 0)
                break;
            shown[best] = true;
            const int nn = snprintf(e.info + len, sizeof(e.info) - len, "%s%02X=%d(%u)", len ? " " : "", best,
                                    e.step[best], uses[best]);
            if (nn < 0 || len + nn >= static_cast<int>(sizeof(e.info)) - 1)
                break;
            len += nn;
        }
        for (int b = 0; b < 256; ++b)
            if (uses[b] && (b & e.mask) == e.mask && (e.step[b] < 0 || e.step[b] >= 0x01000000))
                return "step cost out of range";
        e.recsSum = recs_sum(e.recs, e.count);
        e.snap = static_cast<uint8_t *>(malloc(static_cast<size_t>(e.count) * 8));
        if (!e.snap)
            return "out of memory";
        std::memcpy(e.snap, e.recs, static_cast<size_t>(e.count) * 8);
        return nullptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return "memory fault";
    }
}

// ---------------------------------------------------------------------------
// Source table: cheapest cost from the arrow's start hex S to every hex, on the same
// "cheapest ever seen" copy (so it never exceeds the real cost). Built in the background (one
// Dijkstra, ~0.1-0.3 s) whenever the start changes; used only while the copy is unchanged
// (version) and only for the graph it was built for.
// ---------------------------------------------------------------------------
static uint32_t *s_srcDist = nullptr;  // read by the search (main thread)
static uint32_t *s_srcBuild = nullptr; // written by the build thread
static uint32_t *s_srcHeapNode = nullptr, *s_srcHeapPos = nullptr;
static uint32_t s_srcCap = 0;
static bool s_srcReady = false;
static GuideGraph *s_srcGraph = nullptr;
static LONG s_srcVersion = -1;
static uint32_t s_srcNode = kInf;
static volatile uint32_t s_wantSrc = kInf; // start hex seen in the last guided main search
static HANDLE s_srcThread = nullptr;
static volatile LONG s_srcDone = 0;
static GuideGraph *s_srcBuildGraph = nullptr;
static LONG s_srcBuildVersion = 0;
static uint32_t s_srcBuildNode = kInf;
static LONG s_srcLogs = 0;

static DWORD src_inner(GuideGraph &e, uint32_t src) {
    __try {
        MinHeap h = {s_srcHeapNode, s_srcHeapPos, 0, nullptr};
        dijkstra(e, src, false, s_srcBuild, h);
        return s_buildAbort ? 1 : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 1;
    }
}

static DWORD WINAPI src_thread(LPVOID) {
    if (src_inner(*s_srcBuildGraph, s_srcBuildNode) == 0)
        InterlockedExchange(&s_srcDone, 1);
    else
        InterlockedExchange(&s_srcDone, 2);
    return 0;
}

static void src_stop() {
    if (s_srcThread) {
        InterlockedExchange(&s_buildAbort, 1);
        WaitForSingleObject(s_srcThread, 10000);
        CloseHandle(s_srcThread);
        s_srcThread = nullptr;
        InterlockedExchange(&s_buildAbort, 0);
    }
    s_srcDone = 0;
}

// Main thread, once per search: publish a finished build, start a new one if the start moved.
static void src_update(GuideGraph &e) {
    if (s_srcThread && s_srcDone) {
        WaitForSingleObject(s_srcThread, INFINITE);
        CloseHandle(s_srcThread);
        s_srcThread = nullptr;
        if (s_srcDone == 1) {
            uint32_t *t = s_srcDist;
            s_srcDist = s_srcBuild;
            s_srcBuild = t;
            s_srcGraph = s_srcBuildGraph;
            s_srcVersion = s_srcBuildVersion;
            s_srcNode = s_srcBuildNode;
            s_srcReady = true;
            if (InterlockedIncrement(&s_srcLogs) <= 10)
                Log("[twdll] [ARROW] source table ready for start hex %u", s_srcNode);
        }
        s_srcDone = 0;
    }
    const uint32_t want = s_wantSrc;
    if (s_srcThread || want == kInf || want >= e.count)
        return;
    if (s_srcReady && s_srcGraph == &e && s_srcVersion == e.version && s_srcNode == want)
        return;
    const uint32_t need = e.count + 1;
    if (s_srcCap < need) {
        free(s_srcDist);
        free(s_srcBuild);
        free(s_srcHeapNode);
        free(s_srcHeapPos);
        s_srcReady = false;
        s_srcDist = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * need));
        s_srcBuild = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * need));
        s_srcHeapNode = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * need));
        s_srcHeapPos = static_cast<uint32_t *>(malloc(sizeof(uint32_t) * need));
        if (!s_srcDist || !s_srcBuild || !s_srcHeapNode || !s_srcHeapPos) {
            s_srcCap = 0;
            return;
        }
        s_srcCap = need;
    }
    s_srcBuildGraph = &e;
    s_srcBuildVersion = e.version;
    s_srcBuildNode = want;
    s_srcDone = 0;
    s_srcThread = CreateThread(nullptr, 0, src_thread, nullptr, 0, nullptr);
}

// A graph entry is being freed or reused: drop any source table tied to it.
static void src_forget(GuideGraph &e) {
    if (s_srcThread && s_srcBuildGraph == &e)
        src_stop();
    if (s_srcGraph == &e) {
        s_srcReady = false;
        s_srcGraph = nullptr;
    }
}

static void src_free() {
    src_stop();
    free(s_srcDist);
    free(s_srcBuild);
    free(s_srcHeapNode);
    free(s_srcHeapPos);
    s_srcDist = s_srcBuild = s_srcHeapNode = s_srcHeapPos = nullptr;
    s_srcCap = 0;
    s_srcReady = false;
    s_srcGraph = nullptr;
    s_wantSrc = kInf;
}

static bool guide_check_same(const GuideGraph &e, const char *g) {
    __try {
        return e.graph == g && e.mask == *reinterpret_cast<const uint8_t *>(g + 0x7BC) &&
               e.count == *reinterpret_cast<const uint32_t *>(g + 0xA8) &&
               e.recs == *reinterpret_cast<const uint8_t *const *>(g + 0xAC) &&
               e.tableSum == table_sum(g);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Once per search. Starts a background build for a graph seen for the first time (or changed).
static bool guide_ready(const char *g, int target) {
    const LONG serial = s_searchSerial;
    if (s_cur && s_cur->serial == serial && s_cur->graph == g)
        return s_cur->state == 2;
    GuideGraph *e = nullptr;
    for (GuideGraph &c : s_ggs)
        if (c.graph == g && c.state != 0)
            e = &c;
    if (e && e->state == 1) // still building
        return false;
    if (e && e->state == 4) { // records got cheaper: rebuild on the merged copy, same graph
        if (s_buildThread) {
            if (WaitForSingleObject(s_buildThread, 0) != WAIT_OBJECT_0)
                return false;
            CloseHandle(s_buildThread);
            s_buildThread = nullptr;
        }
        e->state = 1;
        s_buildArgs.e = e;
        s_buildArgs.root = static_cast<uint32_t>(target) < e->count ? static_cast<uint32_t>(target) : e->land[0];
        s_buildThread = CreateThread(nullptr, 0, build_thread, nullptr, 0, nullptr);
        if (!s_buildThread)
            e->state = 3;
        return false;
    }
    if (e && !guide_check_same(*e, g)) {
        guide_stop_build();
        guide_free(*e);
        e = nullptr;
    }
    if (!e) {
        if (s_buildThread) { // another graph is building; one at a time
            if (WaitForSingleObject(s_buildThread, 0) != WAIT_OBJECT_0)
                return false;
            CloseHandle(s_buildThread);
            s_buildThread = nullptr;
        }
        e = (s_ggs[0].state == 0 || s_ggs[0].state == 3) ? &s_ggs[0] : &s_ggs[1];
        guide_free(*e);
        const char *why = guide_snapshot(*e, g);
        if (why || static_cast<uint32_t>(target) >= e->count) {
            e->state = 3;
            if (InterlockedIncrement(&s_guideLogs) <= 20)
                Log("[twdll] [ARROW] exact guide OFF for graph %p: %s (vanilla search used)", g, why ? why : "target");
            return false;
        }
        e->state = 1;
        s_buildArgs.e = e;
        s_buildArgs.root = static_cast<uint32_t>(target);
        s_buildThread = CreateThread(nullptr, 0, build_thread, nullptr, 0, nullptr);
        if (!s_buildThread)
            e->state = 3;
        if (InterlockedIncrement(&s_guideLogs) <= 20)
            Log("[twdll] [ARROW] exact guide: building landmark tables for graph %p in the background", g);
        return false;
    }
    if (e->state != 2)
        return false;
    e->serial = serial;
    e->target = -1;
    s_cur = e;
    src_update(*e);
    return true;
}

// The hex records change while playing (seen: step type C0 count 41193 -> 44450). The tables stay
// valid as long as no step got CHEAPER: a dearer or blocked step can only raise the real cost,
// and the bound is a lower bound. So on a change, compare with the copy the tables were built from:
//   - only dearer / blocked steps (and crossings removed): keep the tables, accept the new copy
//   - any step cheaper, newly passable, or a new crossing: tables off and rebuilt
// Checked before every arrow route (at most every 100 ms) and at drag start.
static LONG s_mapChangeLogs = 0;
static LONG s_mapKept = 0, s_mapRebuilt = 0;

static int diff_inner(GuideGraph &e, uint32_t &changedHexes, uint32_t &cheaper, uint32_t &dearer, char *sample,
                      size_t sampleLen) {
    __try {
        const uint8_t *now = e.recs;
        int len = 0;
        for (uint32_t i = 0; i < e.count; ++i) {
            const uint8_t *a = e.snap + static_cast<size_t>(i) * 8;
            const uint8_t *b = now + static_cast<size_t>(i) * 8;
            if (std::memcmp(a, b, 8) == 0)
                continue;
            ++changedHexes;
            uint32_t ch = 0, de = 0;
            char before[64] = "";
            snprintf(before, sizeof(before), "%02X%02X%02X%02X%02X%02X/%04X", a[0], a[1], a[2], a[3], a[4], a[5],
                     *reinterpret_cast<const uint16_t *>(a + 6));
            uint8_t *m = e.snap + static_cast<size_t>(i) * 8; // == a: merged in place
            for (int d = 0; d < 6; ++d) {
                if (a[d] == b[d])
                    continue;
                const bool pa = (a[d] & e.mask) == e.mask, pb = (b[d] & e.mask) == e.mask;
                if (pb && (!pa || e.step[b[d]] < e.step[a[d]])) {
                    ++ch;
                    m[d] = b[d]; // keep the cheapest version of this step
                } else {
                    ++de;
                }
            }
            const bool ca = (*reinterpret_cast<const uint16_t *>(a + 6) & 0xF000) == 0x5000;
            const bool cb = (*reinterpret_cast<const uint16_t *>(b + 6) & 0xF000) == 0x5000;
            if (cb && !ca) {
                ++ch;
                *reinterpret_cast<uint16_t *>(m + 6) =
                    static_cast<uint16_t>((*reinterpret_cast<uint16_t *>(m + 6) & 0x0FFF) | 0x5000);
            }
            cheaper += ch;
            dearer += de;
            if (changedHexes <= 6 && len >= 0 && static_cast<size_t>(len) < sampleLen) {
                const int n = snprintf(sample + len,
                                       sampleLen - len,
                                       "%s%u:%s->%02X%02X%02X%02X%02X%02X/%04X",
                                       len ? " " : "",
                                       i,
                                       before,
                                       b[0], b[1], b[2], b[3], b[4], b[5], *reinterpret_cast<const uint16_t *>(b + 6));
                if (n > 0)
                    len += n;
            }
        }
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

static void guide_check_records() {
    for (GuideGraph &e : s_ggs) {
        if (e.state != 2 || !e.snap)
            continue;
        bool same = false;
        __try {
            same = recs_sum(e.recs, e.count) == e.recsSum;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            same = false;
        }
        if (same)
            continue;
        uint32_t changed = 0, cheaper = 0, dearer = 0;
        char sample[400] = "";
        const int r = diff_inner(e, changed, cheaper, dearer, sample, sizeof(sample));
        __try {
            e.recsSum = recs_sum(e.recs, e.count);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            e.recsSum = 0;
        }
        if (r != 0) {
            e.state = 3;
            e.graph = nullptr;
            continue;
        }
        if (cheaper == 0) {
            // Only dearer than the cheapest seen: the tables stay a valid lower bound.
            ++s_mapKept;
            if (InterlockedIncrement(&s_mapChangeLogs) <= 40)
                Log("[twdll] [ARROW] map changed: %u hexes, %u steps dearer than the cheapest seen, 0 cheaper -> tables kept | %s",
                    changed, dearer, sample);
            continue;
        }
        InterlockedIncrement(&e.version); // the source table (built on the old copy) is no longer valid
        e.state = 4; // rebuilt on the next search, on the merged (cheapest-ever) copy
        ++s_mapRebuilt;
        if (InterlockedIncrement(&s_mapChangeLogs) <= 40)
            Log("[twdll] [ARROW] map changed: %u hexes, %u steps cheaper, %u dearer -> rebuilding | %s",
                changed, cheaper, dearer, sample);
    }
}

static int guide_h(void *graph, int idx, int target) {
    const int h = reinterpret_cast<Heur_t>(g_orig_heur)(graph, idx, target);
    if (g_guideThread == 0 || g_guideThread != GetCurrentThreadId())
        return h;
    ++s_guideCalls;
    if (s_guideRaw < 2) {
        ++s_guideRaw;
        Log("[twdll] [ARROW] game heuristic value: hex %d -> target %d = %d (0x%08X)",
            idx, target, h, static_cast<unsigned int>(h));
    }
    const char *g = static_cast<const char *>(graph);
    if (!g || !guide_ready(g, target))
        return h;
    GuideGraph &e = *s_cur;
    const uint32_t ui = static_cast<uint32_t>(idx), ut = static_cast<uint32_t>(target);
    if (ui >= e.count || ut >= e.count)
        return h;
    if (e.target != target) {
        e.target = target;
        const uint32_t *t = e.tab + static_cast<size_t>(ut) * 2 * kLand;
        for (int k = 0; k < kLand; ++k) {
            e.tF[k] = t[k];
            e.tB[k] = t[kLand + k];
        }
        // The game's own value AT the goal (zone table entry of the goal with itself).
        e.targetZone = reinterpret_cast<Heur_t>(g_orig_heur)(graph, target, target);
    }
    // Only where the game's value equals its value at the goal (0x7FFFFFFF everywhere in the logs):
    // there the game's part is the same constant as at the goal, so priority order is decided by
    // cost + our bound alone, and our bound is 0 at the goal. Anywhere else: the game's value only.
    if (h != e.targetZone)
        return h;
    // Landmark bound (triangle inequality): cost(n -> T) >= d(L, T) - d(L, n) and
    //                                       cost(n -> T) >= d(n, L) - d(T, L).
    uint32_t add = 0;
    const uint32_t *row = e.tab + static_cast<size_t>(ui) * 2 * kLand;
    // Source table: cost(hex -> goal) >= d(S, goal) - d(S, hex), S = where the arrow starts.
    // Exact for every hex on a cheapest route from S, so the search stays on the route.
    if (s_srcReady && s_srcGraph == &e && s_srcVersion == e.version) {
        const uint32_t dT = s_srcDist[ut], dn = s_srcDist[ui];
        if (dT != kInf && dn != kInf && dT > dn)
            add = dT - dn;
    }
    for (int k = 0; k < kLand; ++k) {
        const uint32_t ln = row[k], nl = row[kLand + k];
        if (e.tF[k] != kInf && ln != kInf && e.tF[k] > ln && e.tF[k] - ln > add)
            add = e.tF[k] - ln;
        if (nl != kInf && e.tB[k] != kInf && nl > e.tB[k] && nl - e.tB[k] > add)
            add = nl - e.tB[k];
    }
    ++s_guideUsed;
    if (s_guideSample < 4) {
        ++s_guideSample;
        Log("[twdll] [ARROW] guide sample: hex %d -> target %d, game value %d, added %u", idx, target, h, add);
    }
    // The heap compares priority = cost + heuristic as UNSIGNED 32-bit (FUN_106b7e50 / 106b7e60),
    // and the game's own value is the same for every hex of the landmass (0x7FFFFFFF in the log).
    // Adding the bound keeps the order exact as long as nothing wraps past 2^32.
    const unsigned long long H = static_cast<uint32_t>(h);
    if (H + add + 0x10000000ULL <= 0xFFFFFFFFULL)
        return static_cast<int>(static_cast<uint32_t>(H + add));
    --s_guideUsed;
    return h;
}

// __fastcall with a dummy EDX == __thiscall layout; callee pops the 2 stack args (ret 8).
static int __fastcall guide_site_a(void *graph, void * /*edx*/, int idx, int target) {
    return guide_h(graph, idx, target); // 10B9700A, FUN_10b97000 (relax FUN_106e4710)
}
static int __fastcall guide_site_b(void *graph, void * /*edx*/, int idx, int target) {
    return guide_h(graph, idx, target); // 106B7CAE, FUN_106b7ca0 (relax FUN_106e4450 / 45b0)
}

// The verified loops (all __thiscall, 6 stack args, ret 0x18). Guided only when an arrow / hover
// check on this thread asked for it; every other search (AI, orders, zone) runs as before.
typedef void *(__thiscall *Loop_t)(
    void *s, void *res, uint32_t a1, uint32_t a2, void *goal, uint32_t a4, void *a5);

static void note_start(void *s) {
    __try {
        const uint32_t size = *reinterpret_cast<const uint32_t *>(static_cast<const char *>(s) + 8);
        const uint32_t *data = *reinterpret_cast<const uint32_t *const *>(static_cast<const char *>(s) + 0xC);
        if (size == 1 && data)
            s_wantSrc = data[0];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static void *guided_loop(int slot,
                         void *s,
                         void *res,
                         uint32_t a1,
                         uint32_t a2,
                         void *goal,
                         uint32_t a4,
                         void *a5) {
    g_loopRuns[slot] += g_inArrow;
    const DWORD tid = GetCurrentThreadId();
    const bool guided = g_guideOn && g_guideWant == tid;
    const DWORD prev = g_guideThread;
    if (guided) {
        InterlockedIncrement(&s_searchSerial); // re-check the graph once per search
        g_guideThread = tid;
        if (slot == 4 && g_inArrow)
            note_start(s); // the arrow's main search: its open list holds just the start hex
    }
    void *r = reinterpret_cast<Loop_t>(g_loopOrig[slot])(s, res, a1, a2, goal, a4, a5);
    if (guided)
        g_guideThread = prev;
    return r;
}

// __fastcall with a dummy EDX == __thiscall layout.
static void *__fastcall loop_run_4(
    void *s, void *, void *res, uint32_t a1, uint32_t a2, void *goal, uint32_t a4, void *a5) {
    return guided_loop(4, s, res, a1, a2, goal, a4, a5); // FUN_10a0e0f0
}
static void *__fastcall loop_run_5(
    void *s, void *, void *res, uint32_t a1, uint32_t a2, void *goal, uint32_t a4, void *a5) {
    return guided_loop(5, s, res, a1, a2, goal, a4, a5); // FUN_10a0e360
}
static void *__fastcall loop_run_8(
    void *s, void *, void *res, uint32_t a1, uint32_t a2, void *goal, uint32_t a4, void *a5) {
    return guided_loop(8, s, res, a1, a2, goal, a4, a5); // FUN_10b331b0
}

// Arrow / hover check scope: searches started inside it may be guided.
struct GuideScope {
    DWORD prev;
    bool on;
    explicit GuideScope(bool enable) : prev(g_guideWant), on(enable && g_guideOn) {
        if (on)
            g_guideWant = GetCurrentThreadId();
    }
    ~GuideScope() {
        if (on)
            g_guideWant = prev;
    }
};

// __fastcall with a dummy EDX == __thiscall layout; callee pops the 3 stack args (ret 0xC).
static bool __fastcall hover_can_reach(
    void *pf, void * /*edx*/, int army, uint32_t *cell, long ctx) {
    const DWORD now = GetTickCount();

    if (s_hLastReport == 0)
        s_hLastReport = now;
    if (now - s_hLastReport >= 5000) {
        if constexpr (TWDLL_DEBUG_STATS != 0) Log("[twdll] [HOVER] last 5s: calls %ld, hits %ld, original %.0f ms total (max %.0f ms)",
            s_hCalls,
            s_hHits,
            s_hOrigMs,
            s_hMaxMs);
        s_hCalls = s_hHits = 0;
        s_hOrigMs = s_hMaxMs = 0.0;
        s_hLastReport = now;
    }
    ++s_hCalls;

    const uint32_t c = cell ? *cell : 0;
    const int x = ctx ? *reinterpret_cast<int *>(ctx) : 0;
    float *pff = reinterpret_cast<float *>(reinterpret_cast<char *>(pf) + 0xEC);

    if (s_hover.valid && s_hover.pf == pf && s_hover.army == army && s_hover.cell == c &&
        s_hover.ctx == x && s_hover.hgen == g_hover_gen && s_hover.ogen == g_generation &&
        (now - s_hover.tick) < kHoverMaxAgeMs) {
        ++s_hHits;
        if (s_hover.restoreF)
            std::memcpy(pff, s_hover.f, sizeof(s_hover.f));
        return s_hover.result;
    }

    float before[4];
    std::memcpy(before, pff, sizeof(before));

    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    bool r;
    if (g_guideVerify && g_guideOn) {
        // Verify mode: vanilla first, then guided from the same state; compare.
        const bool rv = reinterpret_cast<CanReach_t>(g_orig_can_reach)(pf, army, cell, ctx);
        float fv[4];
        std::memcpy(fv, pff, sizeof(fv));
        std::memcpy(pff, before, sizeof(before));
        {
            GuideScope gs(true);
            r = reinterpret_cast<CanReach_t>(g_orig_can_reach)(pf, army, cell, ctx);
        }
        ++s_verifyRuns;
        if (rv != r) {
            ++s_verifyDiffs;
            if (s_verifyDiffs <= 50)
                Log("[twdll] [VERIFY] DIFFERENT: army %d hex %08X vanilla says %s, guided says %s",
                    army,
                    static_cast<unsigned int>(c),
                    rv ? "reachable" : "not reachable",
                    r ? "reachable" : "not reachable");
        } else if (std::memcmp(fv, pff, sizeof(fv)) != 0) {
            ++s_verifyFloatDiffs;
        }
        if (s_verifyRuns % 100 == 0)
            Log("[twdll] [VERIFY] %ld hover checks compared: %ld different answers, %ld other differences",
                s_verifyRuns,
                s_verifyDiffs,
                s_verifyFloatDiffs);
    } else {
        GuideScope gs(true);
        r = reinterpret_cast<CanReach_t>(g_orig_can_reach)(pf, army, cell, ctx);
    }
    QueryPerformanceCounter(&t1);
    const double ms = hover_qpc_ms(t1.QuadPart - t0.QuadPart);
    s_hOrigMs += ms;
    if (ms > s_hMaxMs)
        s_hMaxMs = ms;
    ++s_hvRuns;
    s_hvMs += ms;

    s_hover.valid = true;
    s_hover.pf = pf;
    s_hover.army = army;
    s_hover.cell = c;
    s_hover.ctx = x;
    s_hover.hgen = g_hover_gen;
    s_hover.ogen = g_generation;
    s_hover.tick = now;
    s_hover.result = r;
    std::memcpy(s_hover.f, pff, sizeof(s_hover.f));
    s_hover.restoreF = r || (std::memcmp(before, pff, sizeof(before)) != 0);
    return r;
}

// ---------------------------------------------------------------------------
// Route refinement memo (arrow only). After the main search, FUN_10b415d0 refines the arrow route
// with ~50 short searches FUN_10b37080(res, path, from, to, arg) (call at 10B41788). Each one
// starts fresh (FUN_10b37110: new stamp, empty open list) and leaves only res = {found, cost}
// and the hexes in the path vector {cap, size, data}; FUN_10b415d0 reads nothing else. Moving the
// cursor by a hex repeats most (from, to) pairs, and the same inputs on an unchanged map give the
// same answer, so a repeated pair gets the saved answer. Saved answers are dropped when a drag
// starts, after any move order (g_hover_gen) and after 2 s. twdll_arrow_memo_off.txt turns it
// off; in verify mode every saved answer is also searched for real and compared ([MEMO] lines).
// ---------------------------------------------------------------------------
static constexpr uintptr_t FN_REFINE_SEARCH = 0x10B37080; // __thiscall, 5 stack args, ret 0x14
static uintptr_t g_orig_refine = 0;
typedef void *(__thiscall *Refine_t)(
    void *s, void *res, uint32_t *vec, uint32_t from, uint32_t to, uint32_t arg);
static bool g_memoOn = true;

struct MemoEntry {
    bool used;
    void *s;
    uint32_t *vec;
    uint32_t from, to, arg;
    uint32_t pos[4]; // graph+0xEC..0xF8 (start / goal position floats), as bits
    uint32_t res[2];
    uint32_t n;
    uint32_t *hexes;
};
static constexpr int kMemo = 512;
static MemoEntry s_memo[kMemo] = {};
static unsigned s_memoNext = 0;
static LONG s_memoGen = 0;
static DWORD s_memoTick = 0;
static LONG s_memoHits = 0, s_memoMiss = 0, s_memoNoRoom = 0, s_memoChecked = 0, s_memoDiffs = 0;

static void memo_clear() {
    for (MemoEntry &m : s_memo) {
        free(m.hexes);
        m = MemoEntry{};
    }
    s_memoNext = 0;
}

static bool memo_read_pos(void *s, uint32_t out[4]) {
    __try {
        const char *graph = *static_cast<const char *const *>(s);
        std::memcpy(out, graph + 0xEC, 16);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void *__fastcall refine_site(
    void *s, void * /*edx*/, void *res, uint32_t *vec, uint32_t from, uint32_t to, uint32_t arg) {
    Refine_t orig = reinterpret_cast<Refine_t>(g_orig_refine);
    uint32_t pos[4];
    if (!g_inArrow || !g_memoOn || !vec || !memo_read_pos(s, pos))
        return orig(s, res, vec, from, to, arg);

    MemoEntry *hit = nullptr;
    for (MemoEntry &m : s_memo)
        if (m.used && m.s == s && m.vec == vec && m.from == from && m.to == to && m.arg == arg &&
            std::memcmp(m.pos, pos, sizeof(pos)) == 0) {
            hit = &m;
            break;
        }
    if (hit && vec[0] >= hit->n && (hit->n == 0 || vec[2] != 0)) {
        if (g_guideVerify) {
            // Verify: search for real and compare with the saved answer.
            void *r = orig(s, res, vec, from, to, arg);
            const uint32_t *rr = static_cast<const uint32_t *>(res);
            const bool same = (rr[0] & 0xFF) == (hit->res[0] & 0xFF) && rr[1] == hit->res[1] && vec[1] == hit->n &&
                              (hit->n == 0 ||
                               std::memcmp(reinterpret_cast<const void *>(vec[2]), hit->hexes, hit->n * 4) == 0);
            ++s_memoChecked;
            if (!same && ++s_memoDiffs <= 30)
                Log("[twdll] [MEMO] DIFFERENT: %08X -> %08X saved found %u cost %u (%u hexes), real found %u cost %u (%u hexes)",
                    from,
                    to,
                    hit->res[0] & 0xFF,
                    hit->res[1],
                    hit->n,
                    rr[0] & 0xFF,
                    rr[1],
                    vec[1]);
            if (s_memoChecked % 200 == 0)
                Log("[twdll] [MEMO] %ld saved answers checked against a real search: %ld different",
                    s_memoChecked,
                    s_memoDiffs);
            return r;
        }
        uint32_t *r = static_cast<uint32_t *>(res);
        r[0] = (r[0] & 0xFFFFFF00u) | (hit->res[0] & 0xFF);
        r[1] = hit->res[1];
        if (hit->n)
            std::memcpy(reinterpret_cast<void *>(vec[2]), hit->hexes, hit->n * 4);
        vec[1] = hit->n;
        ++s_memoHits;
        return res;
    }
    if (hit)
        ++s_memoNoRoom;
    void *r = orig(s, res, vec, from, to, arg);
    ++s_memoMiss;
    const uint32_t n = vec[1];
    if (n > 100000 || (n && !vec[2]))
        return r;
    MemoEntry &m = hit ? *hit : s_memo[s_memoNext++ % kMemo];
    free(m.hexes);
    m = MemoEntry{};
    if (n) {
        m.hexes = static_cast<uint32_t *>(malloc(n * 4));
        if (!m.hexes)
            return r;
        std::memcpy(m.hexes, reinterpret_cast<const void *>(vec[2]), n * 4);
    }
    const uint32_t *rr = static_cast<const uint32_t *>(res);
    m.used = true;
    m.s = s;
    m.vec = vec;
    m.from = from;
    m.to = to;
    m.arg = arg;
    std::memcpy(m.pos, pos, sizeof(pos));
    m.res[0] = rr[0];
    m.res[1] = rr[1];
    m.n = n;
    return r;
}

// ---------------------------------------------------------------------------
// Arrow route timing (measure only, the game's search runs unchanged).
// FUN_11416990 -> FUN_10a19080 (site B) builds the route arrow; site A (FUN_10a0c5c0) is the
// other caller. One [ARROW] line per 5 s while either runs (first 60 lines).
// ---------------------------------------------------------------------------
static constexpr uintptr_t FN_DRAG_PATH = 0x10A19080;
static uintptr_t g_orig_drag_path = 0;
typedef uint32_t(__thiscall *DragPath_t)(void *pf, int army, uint32_t *cell, void *out, long ctx);

struct DragStats {
    LONG calls;
    double ms;
    double maxMs;
};
static DragStats s_drag[2] = {};
static DWORD s_dragLastReport = 0;
static LONG s_dragReports = 0;

static uint32_t drag_measure(int site, void *pf, int army, uint32_t *cell, void *out, long ctx) {
    const DWORD now = GetTickCount();
    if (s_dragLastReport == 0)
        s_dragLastReport = now;
    if (now - s_dragLastReport >= 5000) {
        if ((s_drag[0].calls || s_drag[1].calls) && s_dragReports < 60) {
            ++s_dragReports;
            Log("[twdll] [ARROW] last 5s: arrow route calls %ld, %.0f ms total, %.2f ms/call, max %.1f ms | "
                "hover checks %ld, %.0f ms total | other calls %ld, %.0f ms | guide %s, used on %ld of %ld hexes",
                s_drag[1].calls,
                s_drag[1].ms,
                s_drag[1].calls ? s_drag[1].ms / s_drag[1].calls : 0.0,
                s_drag[1].maxMs,
                s_hvRuns,
                s_hvMs,
                s_drag[0].calls,
                s_drag[0].ms,
                g_guideOn ? "on" : "off",
                s_guideUsed,
                s_guideCalls);
        }
        if (s_drag[1].calls && s_dragReports <= 60) {
            char line[1024];
            int len = 0;
            for (int i = 0; i < kLoops; ++i) {
                if (!g_loopRuns[i] && !g_loopPops[i])
                    continue;
                const int n = snprintf(line + len,
                                   sizeof(line) - len,
                                   " | %08X: %ld runs, %ld hexes (%.0f per run)",
                                   static_cast<unsigned int>(kLoopFn[i]),
                                   g_loopRuns[i],
                                   g_loopPops[i],
                                   g_loopRuns[i] ? static_cast<double>(g_loopPops[i]) / g_loopRuns[i] : 0.0);
                if (n < 0 || len + n >= static_cast<int>(sizeof(line)) - 1)
                    break;
                len += n;
            }
            Log("[twdll] [SEARCH] during %ld arrow routes:%s", s_drag[1].calls, len > 0 ? line : " no search loop ran");
        }
        for (int i = 0; i < kLoops; ++i)
            g_loopRuns[i] = g_loopPops[i] = 0;
        s_drag[0] = DragStats{};
        s_drag[1] = DragStats{};
        s_hvRuns = 0;
        s_hvMs = 0.0;
        s_guideUsed = s_guideCalls = 0;
        if ((s_memoHits || s_memoMiss) && s_dragReports <= 60)
            Log("[twdll] [MEMO] refine searches: %ld reused, %ld searched%s",
                s_memoHits,
                s_memoMiss,
                s_memoNoRoom ? " (some saved answers did not fit the path buffer)" : "");
        s_memoHits = s_memoMiss = s_memoNoRoom = 0;
        s_dragLastReport = now;
    }

    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    const uint32_t r = reinterpret_cast<DragPath_t>(g_orig_drag_path)(pf, army, cell, out, ctx);
    QueryPerformanceCounter(&t1);
    const double ms = hover_qpc_ms(t1.QuadPart - t0.QuadPart);
    ++s_drag[site].calls;
    s_drag[site].ms += ms;
    if (ms > s_drag[site].maxMs)
        s_drag[site].maxMs = ms;
    return r;
}

static uint32_t __fastcall drag_site_a(
    void *pf, void *, int army, uint32_t *cell, void *out, long ctx) {
    return drag_measure(0, pf, army, cell, out, ctx);
}

// Arrow route: the game's own search, guided by the exact lower bound above.
static uint32_t __fastcall drag_site_b(
    void *pf, void *, int army, uint32_t *cell, void *out, long ctx) {
    GuideScope gs(true);
    const DWORD now = GetTickCount();
    static DWORD s_memoStart = 0;
    if (now - s_memoTick > 300 || s_memoGen != g_hover_gen || now - s_memoStart > 2000) {
        s_memoStart = now;
        memo_clear(); // new drag, or something moved since the saved answers
        guide_check_records();
        s_memoGen = g_hover_gen;
    }
    s_memoTick = now;
    {
        static DWORD s_lastMapCheck = 0;
        if (now - s_lastMapCheck >= 100) {
            s_lastMapCheck = now;
            guide_check_records();
        }
    }
    g_inArrow = 1;
    const uint32_t r = drag_measure(1, pf, army, cell, out, ctx);
    g_inArrow = 0;
    return r;
}

// ---------------------------------------------------------------------------
// Call-site patch table
// ---------------------------------------------------------------------------
struct Patch {
    const char *name;
    uintptr_t site;     // Ghidra address of the E8 CALL
    uintptr_t expected; // Ghidra address of the original callee
    void *target;       // replacement
    int depends;        // index of a patch that must be active first, or -1
    int32_t orig_rel;
    bool active;
};

static Patch g_patches[] = {
    {"build_wrapper", 0x116214F7, FN_BUILD, (void *)&build_wrapper, -1, 0, false},     // 0
    {"find_phase2", 0x11622E43, FN_FIND, (void *)&fast_find, 0, 0, false},             // 1  (C)
    {"find_fd0", 0x1162206B, FN_FIND2, (void *)&fast_find, 0, 0, false},               // 2  (C)
    {"find_2190", 0x1162228C, FN_FIND2, (void *)&fast_find, 0, 0, false},              // 3  (C)
    {"reach_wrapper", 0x1158DB4C, FN_REACH, (void *)&reach_wrapper, -1, 0, false},     // 4
    {"find_reach", 0x1158DC5D, FN_FIND2, (void *)&fast_find, 4, 0, false},             // 5  (A)
    {"border_guard", 0x11622F89, FN_BORDER, (void *)&border_guard, -1, 0, false},      // 6  (B)
    {"hover_cache", 0x114581E5, FN_CAN_REACH, (void *)&hover_can_reach, -1, 0, false}, // 7  hover
    {"find_dcb0", 0x1158DD39, FN_FIND2, (void *)&fast_find, 4, 0, false}, // 8  drag: FUN_1158dcb0
    {"find_de80", 0x1158DF6A, FN_FIND2, (void *)&fast_find, 4, 0, false}, // 9  drag: FUN_1158de80
    {"drag_a", 0x10A0C5E7, FN_DRAG_PATH, (void *)&drag_site_a, -1, 0, false}, // 10 measure only
    {"drag_b", 0x114169A2, FN_DRAG_PATH, (void *)&drag_site_b, -1, 0, false}, // 11 arrow + guide
    // [SEARCH] diagnostics: one counter at each search loop's caller and heap pop
    {"loop_106b8010", 0x106B7FEA, 0x106B8010, (void *)&loop_run_0, -1, 0, false},
    {"pop_106b8010", 0x106B8052, FN_HEAP_POP, (void *)&loop_pop_0, -1, 0, false},
    {"loop_106b8260", 0x106B823A, 0x106B8260, (void *)&loop_run_1, -1, 0, false},
    {"pop_106b8260", 0x106B82A2, FN_HEAP_POP, (void *)&loop_pop_1, -1, 0, false},
    {"loop_106b84b0", 0x106B848A, 0x106B84B0, (void *)&loop_run_2, -1, 0, false},
    {"pop_106b84b0", 0x106B84F2, FN_HEAP_POP, (void *)&loop_pop_2, -1, 0, false},
    {"loop_106b8700", 0x106B86DA, 0x106B8700, (void *)&loop_run_3, -1, 0, false},
    {"pop_106b8700", 0x106B8742, FN_HEAP_POP, (void *)&loop_pop_3, -1, 0, false},
    {"loop_10a0e0f0", 0x10A0E0CA, 0x10A0E0F0, (void *)&loop_run_4, -1, 0, false},
    {"pop_10a0e0f0", 0x10A0E132, FN_HEAP_POP, (void *)&loop_pop_4, -1, 0, false},
    {"loop_10a0e360", 0x10A0E33A, 0x10A0E360, (void *)&loop_run_5, -1, 0, false},
    {"pop_10a0e360", 0x10A0E3A2, FN_HEAP_POP, (void *)&loop_pop_5, -1, 0, false},
    {"loop_10aa3590", 0x10AA356A, 0x10AA3590, (void *)&loop_run_6, -1, 0, false},
    {"pop_10aa3590", 0x10AA35D2, FN_HEAP_POP, (void *)&loop_pop_6, -1, 0, false},
    {"loop_10aa3800", 0x10AA37DA, 0x10AA3800, (void *)&loop_run_7, -1, 0, false},
    {"pop_10aa3800", 0x10AA3842, FN_HEAP_POP, (void *)&loop_pop_7, -1, 0, false},
    {"loop_10b331b0", 0x10B3318A, 0x10B331B0, (void *)&loop_run_8, -1, 0, false},
    {"pop_10b331b0", 0x10B331F4, FN_HEAP_POP, (void *)&loop_pop_8, -1, 0, false},
    {"loop_10b33440", 0x10B3341A, 0x10B33440, (void *)&loop_run_9, -1, 0, false},
    {"pop_10b33440", 0x10B33484, FN_HEAP_POP, (void *)&loop_pop_9, -1, 0, false},
    {"loop_10b336d0", 0x10B336AA, 0x10B336D0, (void *)&loop_run_10, -1, 0, false},
    {"pop_10b336d0", 0x10B33712, FN_HEAP_POP, (void *)&loop_pop_10, -1, 0, false},
    {"loop_10b33920", 0x10B338FA, 0x10B33920, (void *)&loop_run_11, -1, 0, false},
    {"pop_10b33920", 0x10B33962, FN_HEAP_POP, (void *)&loop_pop_11, -1, 0, false},
    {"guide_heur_a", 0x10B9700A, FN_HEUR, (void *)&guide_site_a, -1, 0, false}, // in FUN_10b97000
    {"guide_heur_b", 0x106B7CAE, FN_HEUR, (void *)&guide_site_b, -1, 0, false}, // in FUN_106b7ca0
    {"route_memo", 0x10B41788, FN_REFINE_SEARCH, (void *)&refine_site, -1, 0, false}, // in FUN_10b415d0
};
static constexpr int PATCH_COUNT = sizeof(g_patches) / sizeof(g_patches[0]);

static bool write_rel(uint8_t *site, int32_t rel) {
    DWORD old;
    if (!VirtualProtect(site + 1, 4, PAGE_EXECUTE_READWRITE, &old))
        return false;
    *reinterpret_cast<int32_t *>(site + 1) = rel;
    VirtualProtect(site + 1, 4, old, &old);
    FlushInstructionCache(GetCurrentProcess(), site, 5);
    return true;
}

static bool patch_one(Patch &p) {
    uint8_t *s = reinterpret_cast<uint8_t *>(g_base + (p.site - GH));
    if (s[0] != 0xE8) {
        Log("[twdll] [OVERLAY_FIX] %s: no CALL opcode at 0x%08X",
            p.name,
            static_cast<unsigned int>(p.site));
        return false;
    }
    const int32_t rel = *reinterpret_cast<int32_t *>(s + 1);
    const uintptr_t cur = reinterpret_cast<uintptr_t>(s) + 5 + rel;
    const uintptr_t exp = g_base + (p.expected - GH);
    if (cur != exp) {
        Log("[twdll] [OVERLAY_FIX] %s: CALL at 0x%08X targets 0x%08X, expected 0x%08X",
            p.name,
            static_cast<unsigned int>(p.site),
            static_cast<unsigned int>(cur - g_base + GH),
            static_cast<unsigned int>(p.expected));
        return false;
    }
    const int32_t nrel = static_cast<int32_t>(reinterpret_cast<uintptr_t>(p.target) -
                                              (reinterpret_cast<uintptr_t>(s) + 5));
    if (!write_rel(s, nrel)) {
        Log("[twdll] [OVERLAY_FIX] %s: VirtualProtect failed", p.name);
        return false;
    }
    p.orig_rel = rel;
    p.active = true;
    return true;
}

void install_overlay_fix() {
    if (g_installed)
        return;

    const uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleA("empire.retail.dll"));
    if (!base) {
        Log("[twdll] [OVERLAY_FIX] empire.retail.dll not found");
        return;
    }
    g_base = base;
    Log("[twdll] [OVERLAY_FIX] empire.retail.dll base 0x%08X", static_cast<unsigned int>(base));

    g_orig_build = base + (FN_BUILD - GH);
    g_orig_reach = base + (FN_REACH - GH);
    g_orig_border = base + (FN_BORDER - GH);
    g_orig_can_reach = base + (FN_CAN_REACH - GH);
    g_orig_drag_path = base + (FN_DRAG_PATH - GH);
    g_orig_heur = base + (FN_HEUR - GH);
    for (int i = 0; i < kLoops; ++i)
        g_loopOrig[i] = base + (kLoopFn[i] - GH);
    g_popOrig = base + (FN_HEAP_POP - GH);
    g_orig_refine = base + (FN_REFINE_SEARCH - GH);
    {
        char path[MAX_PATH];
        const DWORD n = GetModuleFileNameA(nullptr, path, MAX_PATH);
        char *slash = (n > 0 && n < MAX_PATH) ? strrchr(path, '\\') : nullptr;
        if (slash && static_cast<size_t>(slash - path) + 32 < MAX_PATH) {
            strcpy(slash + 1, "twdll_arrow_exact_off.txt");
            g_guideOn = GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES;
            strcpy(slash + 1, "twdll_arrow_verify.txt");
            g_guideVerify = GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
            strcpy(slash + 1, "twdll_arrow_memo_off.txt");
            g_memoOn = GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES;
        }
        Log("[twdll] [ARROW] exact guide %s, route memo %s%s",
            g_guideOn ? "enabled" : "disabled (twdll_arrow_exact_off.txt)",
            g_memoOn ? "enabled" : "disabled (twdll_arrow_memo_off.txt)",
            g_guideVerify ? ", verify mode (twdll_arrow_verify.txt)" : "");
    }
    g_interior_count = reinterpret_cast<const volatile DWORD *>(base + (DAT_INTERIOR_COUNT - GH));

    int ok = 0;
    for (int i = 0; i < PATCH_COUNT; ++i) {
        Patch &p = g_patches[i];
        if (p.depends >= 0 && !g_patches[p.depends].active) {
            Log("[twdll] [OVERLAY_FIX] %s: skipped (needs %s)", p.name, g_patches[p.depends].name);
            continue;
        }
        if (patch_one(p)) {
            ++ok;
            Log("[twdll] [OVERLAY_FIX] %s: OK", p.name);
        }
    }
    Log("[twdll] [OVERLAY_FIX] %d/%d patches active (border threshold %u cells)",
        ok,
        PATCH_COUNT,
        static_cast<unsigned int>(g_border_threshold));
    g_installed = true; // even if partial: uninstall restores whatever is active
}

// Called from uninstall_campaign_hooks(): the DLL unloads after this, so nothing in
// empire.retail.dll may keep pointing at our code.
void uninstall_overlay_fix() {
    if (!g_installed)
        return;
    Log("[twdll] [OVERLAY_FIX] stats: border runs %ld, border skips %ld, hash rebuilds %ld",
        g_border_runs,
        g_border_skips,
        g_rebuilds);
    for (int i = PATCH_COUNT - 1; i >= 0; --i) {
        Patch &p = g_patches[i];
        if (!p.active)
            continue;
        uint8_t *s = reinterpret_cast<uint8_t *>(g_base + (p.site - GH));
        if (write_rel(s, p.orig_rel))
            p.active = false;
    }
    s_idx.clear();
    s_begin = nullptr;
    s_count = 0;
    s_gen = -1;
    s_hover.valid = false;
    g_guideThread = 0;
    g_guideWant = 0;
    memo_clear();
    src_free();
    guide_stop_build();
    for (GuideGraph &c : s_ggs)
        guide_free(c);
    s_cur = nullptr;
    g_installed = false;
    Log("[twdll] [OVERLAY_FIX] restored original code");
}