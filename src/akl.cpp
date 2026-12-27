/******************************************************************************
*
* akl.cpp
*
* Reproduction of the Anonymous Key-Leakage (AKL) attacks from Section 4 of
*
*   P. T. Le, H. Q. Le, V. C. Trinh,
*   "Several Attacks on Attribute-based Encryption Schemes",
*   Comput. Mater. Contin., 2025.
*
* The AKL attack: a legitimate (malicious) user re-randomizes her own secret
* key, using only PUBLIC parameters (never the master key), into a new valid
* key with fresh randomness. Because the result is distributed exactly like a
* key the authority would have issued, any of the t users holding the same
* attribute set could have produced it -> the leaker stays anonymous at level
* 1/t.
*
* For each scheme the program:
*   1. runs Setup (master secret key) and honest Extract for a user (hidden r),
*   2. the attacker, with public params only, picks r' and re-randomizes to a
*      forged key with randomness r+r',
*   3. independently builds the reference key the authority WOULD issue with
*      randomness r+r' (using the master key),
*   4. checks the forged key equals that reference key, component by component.
*      Equality proves the forged key is a genuine, untraceable key.
*
* Schemes (pairing-based, RELIC BLS12-381):
*   4.2.1  Waters PKC'11      - single malicious user
*   4.2.2  Riepel-Wee CCS'22  - single malicious user
*   4.3    Chen et al. (k=1)  - group of q malicious users, sum(t_i)=1
*
* Usage:  akl [runs] [out.csv]        default runs = 1000
*
******************************************************************************/

#include <relic/relic.h>
#include "sysinfo.h"

static bool InitializeRelic()
{
    if(core_init() != RLC_OK) { core_clean(); return false; }
    if(pc_param_set_any() != RLC_OK) { core_clean(); return false; }
    return true;
}
static void CleanRelic() { core_clean(); }

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace std;
using Clock = chrono::steady_clock;

static bn_t ORDER;   // group order

static void rnd(bn_t x) { bn_rand_mod(x, ORDER); }

static double ms(Clock::time_point a, Clock::time_point b)
{
    return chrono::duration<double, milli>(b - a).count();
}

struct Res { bool ok; double attack_us; };

/* =====================================================================
   4.2.1  Waters PKC'11
   MSK = g^alpha.  param: g, g^a, h_1..h_N (all in G1).
   Extract(B, r): d0 = g^alpha * (g^a)^r,  d0' = g^r,  d_i = h_i^r (i in B)
   AKL: pick r'; d0 *= (g^a)^r';  d0' *= g^r';  d_i *= h_i^r'   (public only)
   Reference = honest Extract(B, r+r').  Check all components equal.
   ===================================================================== */
static Res attack_waters(int nattr)
{
    bn_t a, alpha, r, rp, R;
    bn_null(a); bn_null(alpha); bn_null(r); bn_null(rp); bn_null(R);
    bn_new(a); bn_new(alpha); bn_new(r); bn_new(rp); bn_new(R);
    rnd(a); rnd(alpha); rnd(r); rnd(rp);
    bn_add(R, r, rp); bn_mod(R, R, ORDER);        // R = r + r'

    g1_t g, ga, galpha;
    g1_null(g); g1_null(ga); g1_null(galpha);
    g1_new(g); g1_new(ga); g1_new(galpha);
    g1_get_gen(g);
    g1_mul(ga, g, a);                              // g^a (public)
    g1_mul(galpha, g, alpha);                      // g^alpha = MSK

    vector<g1_t> h(nattr);                         // attribute bases (public)
    for(int i = 0; i < nattr; ++i) { g1_null(h[i]); g1_new(h[i]); g1_rand(h[i]); }

    // honest key for the user (randomness r)
    g1_t d0, d0p; vector<g1_t> d(nattr);
    g1_null(d0); g1_null(d0p); g1_new(d0); g1_new(d0p);
    g1_t tmp; g1_null(tmp); g1_new(tmp);
    g1_mul(tmp, ga, r); g1_add(d0, galpha, tmp);   // d0 = g^alpha * (g^a)^r
    g1_mul(d0p, g, r);                             // d0' = g^r
    for(int i = 0; i < nattr; ++i) { g1_null(d[i]); g1_new(d[i]); g1_mul(d[i], h[i], r); }

    // ---- AKL attack: re-randomize using public params only ----
    g1_t f0, f0p; vector<g1_t> f(nattr);
    g1_null(f0); g1_null(f0p); g1_new(f0); g1_new(f0p);
    for(int i = 0; i < nattr; ++i) { g1_null(f[i]); g1_new(f[i]); }
    auto t0 = Clock::now();
    g1_mul(tmp, ga, rp); g1_add(f0, d0, tmp);      // f0 = d0 * (g^a)^r'
    g1_mul(tmp, g, rp);  g1_add(f0p, d0p, tmp);    // f0' = d0' * g^r'
    for(int i = 0; i < nattr; ++i) { g1_mul(tmp, h[i], rp); g1_add(f[i], d[i], tmp); }
    auto t1 = Clock::now();

    // ---- reference key the authority would issue with randomness R=r+r' ----
    g1_t e0, e0p; vector<g1_t> e(nattr);
    g1_null(e0); g1_null(e0p); g1_new(e0); g1_new(e0p);
    g1_mul(tmp, ga, R); g1_add(e0, galpha, tmp);
    g1_mul(e0p, g, R);
    bool ok = (g1_cmp(f0, e0) == RLC_EQ) && (g1_cmp(f0p, e0p) == RLC_EQ);
    for(int i = 0; i < nattr && ok; ++i)
    {
        g1_null(e[i]); g1_new(e[i]); g1_mul(e[i], h[i], R);
        if(g1_cmp(f[i], e[i]) != RLC_EQ) ok = false;
        g1_free(e[i]);
    }

    for(int i = 0; i < nattr; ++i) { g1_free(h[i]); g1_free(d[i]); g1_free(f[i]); }
    g1_free(g); g1_free(ga); g1_free(galpha); g1_free(d0); g1_free(d0p);
    g1_free(f0); g1_free(f0p); g1_free(e0); g1_free(e0p); g1_free(tmp);
    bn_free(a); bn_free(alpha); bn_free(r); bn_free(rp); bn_free(R);
    return { ok, ms(t0, t1) * 1000.0 };
}

/* =====================================================================
   4.2.2  Riepel-Wee CCS'22   (Type-3: d0,d_u in G1, d0' in G2)
   MSK = alpha.  H(N+1), H(u) in G1 (modelled as random bases).
   Extract(B, r): d0 = g^alpha * H(N+1)^r, d0' = g~^r, d_u = H(u)^r
   AKL: pick r'; d0 *= H(N+1)^r'; d0' *= g~^r'; d_u *= H(u)^r'
   ===================================================================== */
static Res attack_riepel_wee(int nattr)
{
    bn_t alpha, r, rp, R;
    bn_null(alpha); bn_null(r); bn_null(rp); bn_null(R);
    bn_new(alpha); bn_new(r); bn_new(rp); bn_new(R);
    rnd(alpha); rnd(r); rnd(rp);
    bn_add(R, r, rp); bn_mod(R, R, ORDER);

    g1_t g, galpha, HN;                            // g, g^alpha, H(N+1)
    g1_null(g); g1_null(galpha); g1_null(HN);
    g1_new(g); g1_new(galpha); g1_new(HN);
    g1_get_gen(g); g1_mul(galpha, g, alpha); g1_rand(HN);
    g2_t gt_; g2_null(gt_); g2_new(gt_); g2_get_gen(gt_);   // g~

    vector<g1_t> H(nattr);
    for(int i = 0; i < nattr; ++i) { g1_null(H[i]); g1_new(H[i]); g1_rand(H[i]); }

    // honest key (randomness r)
    g1_t d0; vector<g1_t> d(nattr); g2_t d0p;
    g1_null(d0); g1_new(d0); g2_null(d0p); g2_new(d0p);
    g1_t t1g; g1_null(t1g); g1_new(t1g);
    g2_t t2g; g2_null(t2g); g2_new(t2g);
    g1_mul(t1g, HN, r); g1_add(d0, galpha, t1g);   // d0 = g^alpha * H(N+1)^r
    g2_mul(d0p, gt_, r);                           // d0' = g~^r
    for(int i = 0; i < nattr; ++i) { g1_null(d[i]); g1_new(d[i]); g1_mul(d[i], H[i], r); }

    // AKL attack
    g1_t f0; vector<g1_t> f(nattr); g2_t f0p;
    g1_null(f0); g1_new(f0); g2_null(f0p); g2_new(f0p);
    for(int i = 0; i < nattr; ++i) { g1_null(f[i]); g1_new(f[i]); }
    auto s0 = Clock::now();
    g1_mul(t1g, HN, rp); g1_add(f0, d0, t1g);
    g2_mul(t2g, gt_, rp); g2_add(f0p, d0p, t2g);
    for(int i = 0; i < nattr; ++i) { g1_mul(t1g, H[i], rp); g1_add(f[i], d[i], t1g); }
    auto s1 = Clock::now();

    // reference honest key with randomness R
    g1_t e0; g2_t e0p; g1_null(e0); g1_new(e0); g2_null(e0p); g2_new(e0p);
    g1_mul(t1g, HN, R); g1_add(e0, galpha, t1g);
    g2_mul(e0p, gt_, R);
    bool ok = (g1_cmp(f0, e0) == RLC_EQ) && (g2_cmp(f0p, e0p) == RLC_EQ);
    for(int i = 0; i < nattr && ok; ++i)
    {
        g1_t ei; g1_null(ei); g1_new(ei); g1_mul(ei, H[i], R);
        if(g1_cmp(f[i], ei) != RLC_EQ) ok = false;
        g1_free(ei);
    }

    for(int i = 0; i < nattr; ++i) { g1_free(H[i]); g1_free(d[i]); g1_free(f[i]); }
    g1_free(g); g1_free(galpha); g1_free(HN); g2_free(gt_);
    g1_free(d0); g2_free(d0p); g1_free(f0); g2_free(f0p);
    g1_free(e0); g2_free(e0p); g1_free(t1g); g2_free(t2g);
    bn_free(alpha); bn_free(r); bn_free(rp); bn_free(R);
    return { ok, ms(s0, s1) * 1000.0 };
}

/* =====================================================================
   4.3  Chen et al. [29], group attack, competitive case k = 1.
   User u_i key: K0 = g^(b.r_i), K_j = g^(a_j.r_i) (j=1..m),
                 K_{l+1} = g^(kappa + c.r_i).   b,a_j,c,kappa in master key.
   q>=2 users pick t_i with sum(t_i)=1 and set K'_x = prod_i (K_{i,x})^{t_i}.
   Then r' = sum_i t_i.r_i, and because sum(t_i)=1 the kappa term survives:
       K'_{l+1} = g^(kappa + c.r').
   Reference = honest key with randomness r' (same kappa). Check equality.
   ===================================================================== */
/* =====================================================================
   4.3  Chen et al. [29], group attack, competitive case k = 1.
   User u_i key: K0 = g^(b.r_i), K_j = g^(a_j.r_i) (j=1..m),
                 K_{l+1} = g^(kappa + c.r_i).   b,a_j,c,kappa in master key.
   q>=2 users pick t_i with sum(t_i)=1 and set K'_x = prod_i (K_{i,x})^{t_i}.
   Then r' = sum_i t_i.r_i, and because sum(t_i)=1 the kappa term survives:
       K'_{l+1} = g^(kappa + c.r').
   Reference = honest key with randomness r' (same kappa). Check equality.
   ===================================================================== */
static Res attack_group_chen(int m, int q)
{
    bn_t b, c, kappa;
    bn_null(b); bn_null(c); bn_null(kappa);
    bn_new(b); bn_new(c); bn_new(kappa);
    rnd(b); rnd(c); rnd(kappa);
    vector<bn_t> a(m);
    for(int j = 0; j < m; ++j) { bn_null(a[j]); bn_new(a[j]); rnd(a[j]); }

    g1_t g; g1_null(g); g1_new(g); g1_get_gen(g);

    // q users, each with own r_i
    vector<bn_t> ri(q);
    for(int i = 0; i < q; ++i) { bn_null(ri[i]); bn_new(ri[i]); rnd(ri[i]); }

    // shares t_i with sum = 1
    vector<bn_t> ti(q);
    bn_t acc; bn_null(acc); bn_new(acc); bn_zero(acc);
    for(int i = 0; i < q - 1; ++i) { bn_null(ti[i]); bn_new(ti[i]); rnd(ti[i]);
        bn_add(acc, acc, ti[i]); bn_mod(acc, acc, ORDER); }
    bn_null(ti[q-1]); bn_new(ti[q-1]);
    // last share = 1 - sum(others) mod p = (p - acc + 1) mod p
    bn_sub(ti[q-1], ORDER, acc);
    bn_t one; bn_null(one); bn_new(one); bn_set_dig(one, 1);
    bn_add(ti[q-1], ti[q-1], one); bn_mod(ti[q-1], ti[q-1], ORDER); bn_free(one);

    // honest keys per user: K0,K_j,K_{l+1}
    auto mk = [&](const bn_t rr, g1_t K0, vector<g1_t>& Kj, g1_t Kl)
    {
        bn_t e; bn_null(e); bn_new(e);
        bn_mul(e, b, rr); bn_mod(e, e, ORDER); g1_mul(K0, g, e);
        for(int j = 0; j < m; ++j) { bn_mul(e, a[j], rr); bn_mod(e, e, ORDER); g1_mul(Kj[j], g, e); }
        bn_mul(e, c, rr); bn_mod(e, e, ORDER); bn_add(e, e, kappa); bn_mod(e, e, ORDER);
        g1_mul(Kl, g, e);                          // g^(kappa + c.rr)
        bn_free(e);
    };

    vector<g1_t> U0(q), UL(q); vector<vector<g1_t>> UJ(q, vector<g1_t>(m));
    for(int i = 0; i < q; ++i)
    {
        g1_null(U0[i]); g1_new(U0[i]); g1_null(UL[i]); g1_new(UL[i]);
        for(int j = 0; j < m; ++j) { g1_null(UJ[i][j]); g1_new(UJ[i][j]); }
        mk(ri[i], U0[i], UJ[i], UL[i]);
    }

    // ---- group AKL attack: K'_x = prod_i (K_{i,x})^{t_i} ----
    g1_t K0, KL; vector<g1_t> KJ(m);
    g1_null(K0); g1_new(K0); g1_null(KL); g1_new(KL);
    for(int j = 0; j < m; ++j) { g1_null(KJ[j]); g1_new(KJ[j]); }
    g1_t tmp; g1_null(tmp); g1_new(tmp);
    auto s0 = Clock::now();
    g1_mul(K0, U0[0], ti[0]); g1_mul(KL, UL[0], ti[0]);
    for(int j = 0; j < m; ++j) g1_mul(KJ[j], UJ[0][j], ti[0]);
    for(int i = 1; i < q; ++i)
    {
        g1_mul(tmp, U0[i], ti[i]); g1_add(K0, K0, tmp);
        g1_mul(tmp, UL[i], ti[i]); g1_add(KL, KL, tmp);
        for(int j = 0; j < m; ++j) { g1_mul(tmp, UJ[i][j], ti[i]); g1_add(KJ[j], KJ[j], tmp); }
    }
    auto s1 = Clock::now();

    // r' = sum t_i r_i ; reference honest key with r'
    bn_t rp; bn_null(rp); bn_new(rp); bn_zero(rp);
    { bn_t e; bn_null(e); bn_new(e);
      for(int i = 0; i < q; ++i) { bn_mul(e, ti[i], ri[i]); bn_mod(e, e, ORDER);
          bn_add(rp, rp, e); bn_mod(rp, rp, ORDER); }
      bn_free(e); }
    g1_t R0, RL; vector<g1_t> RJ(m);
    g1_null(R0); g1_new(R0); g1_null(RL); g1_new(RL);
    for(int j = 0; j < m; ++j) { g1_null(RJ[j]); g1_new(RJ[j]); }
    mk(rp, R0, RJ, RL);

    bool ok = (g1_cmp(K0, R0) == RLC_EQ) && (g1_cmp(KL, RL) == RLC_EQ);
    for(int j = 0; j < m && ok; ++j) if(g1_cmp(KJ[j], RJ[j]) != RLC_EQ) ok = false;

    for(int i = 0; i < q; ++i) { g1_free(U0[i]); g1_free(UL[i]); bn_free(ri[i]); bn_free(ti[i]);
        for(int j = 0; j < m; ++j) g1_free(UJ[i][j]); }
    for(int j = 0; j < m; ++j) { g1_free(KJ[j]); g1_free(RJ[j]); bn_free(a[j]); }
    g1_free(g); g1_free(K0); g1_free(KL); g1_free(R0); g1_free(RL); g1_free(tmp);
    bn_free(b); bn_free(c); bn_free(kappa); bn_free(acc); bn_free(rp);
    return { ok, ms(s0, s1) * 1000.0 };
}

static string ReportName(const string& csv)
{
    size_t dot = csv.find_last_of('.');
    size_t sep = csv.find_last_of("/\\");
    string base = (dot != string::npos && (sep == string::npos || dot > sep))
                  ? csv.substr(0, dot) : csv;
    return base + "_report.txt";
}

int main(int argc, char** argv)
{
    int runs = (argc > 1) ? atoi(argv[1]) : 1000;
    string csv = (argc > 2) ? argv[2] : "akl_attacks_results.csv";
    if(runs < 1) runs = 1;

    if(!InitializeRelic()) { cerr << "RELIC init failed\n"; return 1; }
    bn_null(ORDER); bn_new(ORDER); g1_get_ord(ORDER);

    const int NATTR = 5;   // size of the common attribute set
    const int Q = 3;       // colluding users in the group attack (q >= 2)


    const string library = string("RELIC ") + RLC_VERSION + ", BLS12-381 (FP_PRIME="
                         + to_string(FP_PRIME) + ")";
    MachineInfo mi = GetMachineInfo();
    string machine = MachineInfoText(mi, library);


    // run each attack 'runs' times, keep success count and mean attack time
    auto bench = [&](const char* name, const char* kind, auto fn)
    {
        int ok = 0; double tot = 0;
        for(int i = 0; i < runs; ++i) { Res x = fn(); if(x.ok) ++ok; tot += x.attack_us; }
        return make_pair(ok, tot / runs);
    };

    ostringstream table;
    table << left << setw(26) << "He ma hoa"
          << setw(44) << "Tai ngau nhien hoa (khoa gia mao)"
          << right << setw(12) << "Tan cong(us)"
          << setw(14) << "Gia mao==that" << "\n";

    cout << "============================================================\n"
         << " Tan cong Anonymous Key-Leakage (AKL) (Muc 4)\n"
         << " Le, Le, Trinh - Several Attacks on ABE Schemes, 2025\n"
         << "============================================================\n"
         << machine
         << "So lan chay/he ma hoa : " << runs << "  (tap thuoc tinh chung = " << NATTR
         << ", so nguoi nhom q = " << Q << ")\n\n"
         << table.str();

    ofstream out(csv);
    if(!out) { cerr << "Cannot write " << csv << "\n"; return 1; }
    out << "scheme,attacker,rerandomization_formula,runs,forged_equals_real,attack_time_us_mean,"
           "timestamp,computer,cpu,cpu_mhz,cores,threads,ram_gb,os,compiler,library\n";

    struct Item { const char* name; const char* kind; const char* formula; pair<int,double> res; };
    vector<Item> items;
    items.push_back({ "Waters PKC'11 [15]",   "single user",
                      "d0*(g^a)^r', d0'*g^r', d_i*h_i^r'",
                      bench("w","s", [&]{ return attack_waters(NATTR); }) });
    items.push_back({ "Riepel-Wee CCS'22 [22]","single user",
                      "d0*H(N+1)^r', d0'*g~^r', d_u*H(u)^r'",
                      bench("r","s", [&]{ return attack_riepel_wee(NATTR); }) });
    items.push_back({ "Chen et al. [29] (k=1)", "group of q users",
                      "K'_x = prod_i (K_i,x)^{t_i}, with sum(t_i)=1",
                      bench("c","g", [&]{ return attack_group_chen(NATTR, Q); }) });

    bool allok = true;
    for(const auto& it : items)
    {
        int ok = it.res.first; double avg = it.res.second;
        if(ok != runs) allok = false;
        ostringstream row;
        row << left << setw(26) << it.name << setw(44) << it.formula
            << right << fixed << setprecision(3) << setw(12) << avg
            << setw(9) << ok << "/" << runs << "\n";
        cout << row.str() << flush;
        table << row.str();
        out << "\"" << it.name << "\",\"" << it.kind << "\",\"" << it.formula << "\"," << runs << ","
            << ok << "/" << runs << "," << fixed << setprecision(4) << avg << ","
            << mi.timestamp << "," << CsvSafe(mi.computer) << "," << CsvSafe(mi.cpu) << ","
            << mi.cpuMHz << "," << mi.physicalCores << "," << mi.logicalThreads << ","
            << setprecision(1) << mi.ramGB << "," << CsvSafe(mi.os) << ","
            << CsvSafe(mi.compiler) << "," << CsvSafe(library) << "\n";
    }

    string report = ReportName(csv);
    ofstream rep(report);
    rep << "Tan cong Anonymous Key-Leakage (AKL) tren cac he ma hoa CP-ABE pairing\n"
        << "Tai lap Muc 4 cua:\n"
        << "  P.T. Le, H.Q. Le, V.C. Trinh, \"Several Attacks on Attribute-based\n"
        << "  Encryption Schemes\", Comput. Mater. Contin., 2025.\n"
        << "===========================================================\n\n"
        << "[Cau hinh may]\n" << machine << "\n"
        << "[Noi dung minh hoa]\n"
        << "Mot nguoi dung hop le tai ngau nhien hoa khoa cua minh voi randomness moi r+r',\n"
        << "chi dung tham so cong khai (khong dung master key). Khoa gia mao sau do\n"
        << "duoc so sanh tung thanh phan voi khoa ma nha cap quyen SE cap voi randomness\n"
        << "r+r'. Cot \"Gia mao==that\" dem so lan hai khoa trung nhau: khoa bi lam lo la\n"
        << "khoa that ma bat ky ai trong t nguoi cung tap thuoc tinh cung co the tao ra,\n"
        << "nen nguoi lam lo van an danh.\n"
        << "Kich thuoc tap thuoc tinh chung = " << NATTR << "; tan cong nhom dung q = " << Q
        << " nguoi cau ket voi sum(t_i)=1.\n"
        << "Tan cong(us) = thoi gian che mot khoa (micro giay). Nhom BLS12-381 (RELIC).\n\n"
        << "[Ket qua]\n" << table.str()
        << "\nKet luan: moi khoa gia mao deu trung mot khoa that, nen ca ba he ma hoa\n"
        << "deu bi tan cong AKL, dung nhu bai bao chi ra (Muc 4).\n";

    cout << "\n" << (allok ? "Tat ca tan cong AKL thanh cong o moi lan chay."
                           : "CANH BAO: mot so lan khong khop - kiem tra ban build.")
         << "\nKet qua da luu tai:\n  " << csv << "\n  " << report << "\n";

    bn_free(ORDER);
    CleanRelic();
    return allok ? 0 : 2;
}
