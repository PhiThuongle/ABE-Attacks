/********************************************************************
*
* attacks.cpp
*
* Reproduction of the attribute collusion attacks from Section 3 of
*
*   P. T. Le, H. Q. Le, V. C. Trinh,
*   "Several Attacks on Attribute-based Encryption Schemes",
*   Comput. Mater. Contin., 2025.
*
* For each of the three pairing-free (ECC-based) CP-ABE schemes the
* program:
*   1. runs the scheme's honest KeyGen for an authority with a master
*      secret key (MSK),
*   2. gives Bob a key for attributes {i, j} and Alice a key for {i},
*   3. runs the collusion attack so Alice obtains a key for attribute j
*      that she was never issued,
*   4. verifies that the forged key EQUALS the key the authority would
*      have issued to Alice for attribute j (the paper's "Correctness").
*
* All schemes operate on scalars modulo p (the order of secp256r1), the
* same group used by the authors' implementations.  The point of the
* demo is the *attack*, i.e. that collusion forges valid attribute keys,
* which shows the schemes are insecure against the collusion attack.
*
* Usage:
*   attacks [runs] [out.csv]       default runs = 1000
*
********************************************************************/

#include "sysinfo.h"

#include <openssl/bn.h>
#include <openssl/obj_mac.h>
#include <openssl/ec.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>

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

using Clock = std::chrono::steady_clock;

/* ---- scalar arithmetic modulo the curve order p ---- */
struct Zp
{
    BIGNUM* p;
    BN_CTX* ctx;

    Zp()
    {
        ctx = BN_CTX_new();
        p = BN_new();
        EC_GROUP* g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
        EC_GROUP_get_order(g, p, ctx);
        EC_GROUP_free(g);
    }
    ~Zp() { BN_free(p); BN_CTX_free(ctx); }

    BIGNUM* rnd() const { BIGNUM* r = BN_new(); BN_rand_range(r, p); return r; }

    BIGNUM* add(const BIGNUM* a, const BIGNUM* b) const
    { BIGNUM* r = BN_new(); BN_mod_add(r, a, b, p, ctx); return r; }
    BIGNUM* sub(const BIGNUM* a, const BIGNUM* b) const
    { BIGNUM* r = BN_new(); BN_mod_sub(r, a, b, p, ctx); return r; }
    BIGNUM* mul(const BIGNUM* a, const BIGNUM* b) const
    { BIGNUM* r = BN_new(); BN_mod_mul(r, a, b, p, ctx); return r; }
    BIGNUM* inv(const BIGNUM* a) const
    { BIGNUM* r = BN_new(); BN_mod_inverse(r, a, p, ctx); return r; }

    // H : string -> Z_p  (SHA-256 then reduce)
    BIGNUM* hash(const std::string& s) const
    {
        unsigned char d[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), d);
        BIGNUM* h = BN_bin2bn(d, SHA256_DIGEST_LENGTH, nullptr);
        BIGNUM* r = BN_new(); BN_mod(r, h, p, ctx); BN_free(h);
        return r;
    }
    bool eq(const BIGNUM* a, const BIGNUM* b) const { return BN_cmp(a, b) == 0; }
};

static double ms(Clock::time_point a, Clock::time_point b)
{
    return std::chrono::duration<double, std::milli>(b - a).count();
}

struct Res { bool ok; double attack_us; };

/* =====================================================================
   3.1  Ding et al.  SK_{i,GID} = k_i + H(GID) * n     (n = MSK)
   Attack:  X = SK_{i,Bob} - SK_{i,Alice}
            Y = SK_{j,Bob} - X   ==  k_j + H(GID_Alice)*n   (Alice's key)
   ===================================================================== */
static Res attack_ding(const Zp& F)
{
    BIGNUM* n   = F.rnd();                 // master key
    BIGNUM* k_i = F.rnd();                 // per-attribute randomness
    BIGNUM* k_j = F.rnd();
    BIGNUM* hB  = F.hash("GID_Bob");
    BIGNUM* hA  = F.hash("GID_Alice");

    // honest keys
    BIGNUM* sk_i_Bob   = F.add(k_i, F.mul(hB, n));
    BIGNUM* sk_j_Bob   = F.add(k_j, F.mul(hB, n));
    BIGNUM* sk_i_Alice = F.add(k_i, F.mul(hA, n));
    // key Alice should NOT have:
    BIGNUM* sk_j_Alice_true = F.add(k_j, F.mul(hA, n));

    auto t0 = Clock::now();
    BIGNUM* X = F.sub(sk_i_Bob, sk_i_Alice);
    BIGNUM* Y = F.sub(sk_j_Bob, X);        // forged Alice key for attr j
    auto t1 = Clock::now();

    bool ok = F.eq(Y, sk_j_Alice_true);

    for(BIGNUM* b : {n,k_i,k_j,hB,hA,sk_i_Bob,sk_j_Bob,sk_i_Alice,sk_j_Alice_true,X,Y})
        BN_free(b);
    return { ok, ms(t0,t1) * 1000.0 };
}

/* =====================================================================
   3.2  Wang et al.   a_att + u = gamma*r1 + beta*r2
   honest sub-key for an attribute = (r1, r2) with r2 random, r1 derived.
   Attack (att2 for Alice):
       r1_A2 = r1_B2 + r1_A1 - r1_B1 ;  r2_A2 = r2_B2 + r2_A1 - r2_B1
   Check: a_att2 + u_Alice == gamma*r1_A2 + beta*r2_A2
   ===================================================================== */
static Res attack_wang(const Zp& F)
{
    BIGNUM* beta  = F.rnd();
    BIGNUM* gamma = F.rnd();
    BIGNUM* ginv  = F.inv(gamma);
    BIGNUM* a1 = F.rnd();                  // a_att1
    BIGNUM* a2 = F.rnd();                  // a_att2
    BIGNUM* uB = F.rnd();                  // Bob's u
    BIGNUM* uA = F.rnd();                  // Alice's u

    // honest sub-key generator: given (a_att + u), pick r2, derive r1
    auto subkey = [&](const BIGNUM* a, const BIGNUM* u, BIGNUM*& r1, BIGNUM*& r2)
    {
        BIGNUM* s = F.add(a, u);
        r2 = F.rnd();
        BIGNUM* br2 = F.mul(beta, r2);
        BIGNUM* num = F.sub(s, br2);
        r1 = F.mul(num, ginv);             // gamma*r1 = s - beta*r2
        BN_free(s); BN_free(br2); BN_free(num);
    };

    BIGNUM *r1B1,*r2B1,*r1B2,*r2B2,*r1A1,*r2A1;
    subkey(a1, uB, r1B1, r2B1);            // Bob att1
    subkey(a2, uB, r1B2, r2B2);            // Bob att2
    subkey(a1, uA, r1A1, r2A1);            // Alice att1

    auto t0 = Clock::now();
    BIGNUM* r1A2 = F.sub(F.add(r1B2, r1A1), r1B1);
    BIGNUM* r2A2 = F.sub(F.add(r2B2, r2A1), r2B1);
    auto t1 = Clock::now();

    // verify (r1A2, r2A2) is a valid Alice key for att2
    BIGNUM* lhs = F.add(a2, uA);
    BIGNUM* rhs = F.add(F.mul(gamma, r1A2), F.mul(beta, r2A2));
    bool ok = F.eq(lhs, rhs);

    for(BIGNUM* b : {beta,gamma,ginv,a1,a2,uB,uA,r1B1,r2B1,r1B2,r2B2,r1A1,r2A1,
                     r1A2,r2A2,lhs,rhs})
        BN_free(b);
    return { ok, ms(t0,t1) * 1000.0 };
}

/* =====================================================================
   3.3  Sowjanya et al.   D_i = H(UID) * alpha * alpha_i^{-1}
   Attack:  D2_Alice = D2_Bob * H(UID_Bob)^{-1} * H(UID_Alice)
   Check == H(UID_Alice) * alpha * alpha_2^{-1}
   ===================================================================== */
static Res attack_sowjanya(const Zp& F)
{
    BIGNUM* alpha = F.rnd();
    BIGNUM* a1 = F.rnd();                  // alpha_1
    BIGNUM* a2 = F.rnd();                  // alpha_2
    BIGNUM* hB = F.hash("UID_Bob");
    BIGNUM* hA = F.hash("UID_Alice");

    // honest keys
    BIGNUM* D2_Bob   = F.mul(hB, F.mul(alpha, F.inv(a2)));
    BIGNUM* D2_true  = F.mul(hA, F.mul(alpha, F.inv(a2)));  // Alice should NOT have it

    auto t0 = Clock::now();
    BIGNUM* D2_Alice = F.mul(F.mul(D2_Bob, F.inv(hB)), hA);
    auto t1 = Clock::now();

    bool ok = F.eq(D2_Alice, D2_true);

    for(BIGNUM* b : {alpha,a1,a2,hB,hA,D2_Bob,D2_true,D2_Alice})
        BN_free(b);
    return { ok, ms(t0,t1) * 1000.0 };
}

static std::string ReportName(const std::string& csv)
{
    size_t dot = csv.find_last_of('.');
    size_t sep = csv.find_last_of("/\\");
    std::string base = (dot != std::string::npos && (sep == std::string::npos || dot > sep))
                       ? csv.substr(0, dot) : csv;
    return base + "_report.txt";
}

int main(int argc, char** argv)
{
    int runs = (argc > 1) ? std::atoi(argv[1]) : 1000;
    std::string csv = (argc > 2) ? argv[2] : "abe_attacks_results.csv";
    if(runs < 1) runs = 1;

    Zp F;

    struct Scheme { const char* name; const char* ref; Res(*fn)(const Zp&); };
    std::vector<Scheme> schemes = {
        { "Ding et al. [5]",     "SK = k_i + H(GID).n",            attack_ding },
        { "Wang et al. [6]",     "a_att + u = g.r1 + b.r2",        attack_wang },
        { "Sowjanya et al. [7]", "D_i = H(UID).alpha.alpha_i^-1",  attack_sowjanya },
    };

    const std::string library = std::string(OpenSSL_version(OPENSSL_VERSION)) + ", curve secp256r1";
    MachineInfo mi = GetMachineInfo();
    std::string machine = MachineInfoText(mi, library);

    std::ostringstream table;
    table << std::left << std::setw(24) << "He ma hoa"
          << std::setw(34) << "Cau truc khoa thuoc tinh"
          << std::right << std::setw(12) << "Tan cong(us)"
          << std::setw(14) << "Gia mao==that" << "\n";

    std::cout << "============================================================\n"
              << " Tan cong cau ket thuoc tinh (Muc 3)\n"
              << " Le, Le, Trinh - Several Attacks on ABE Schemes, 2025\n"
              << "============================================================\n"
              << machine
              << "So lan chay/he ma hoa : " << runs << "\n\n"
              << table.str();

    std::ofstream out(csv);
    if(!out) { std::cerr << "Cannot write " << csv << "\n"; return 1; }
    out << "scheme,key_structure,runs,forged_equals_real,attack_time_us_mean,"
           "timestamp,computer,cpu,cpu_mhz,cores,threads,ram_gb,os,compiler,library\n";

    bool allok = true;
    for(const auto& s : schemes)
    {
        int ok = 0;
        double total = 0;
        for(int r = 0; r < runs; ++r)
        {
            Res x = s.fn(F);
            if(x.ok) ++ok;
            total += x.attack_us;
        }
        double avg = total / runs;
        if(ok != runs) allok = false;

        std::ostringstream row;
        row << std::left << std::setw(24) << s.name
            << std::setw(34) << s.ref
            << std::right << std::fixed << std::setprecision(3) << std::setw(12) << avg
            << std::setw(9) << ok << "/" << runs << "\n";
        std::cout << row.str() << std::flush;
        table << row.str();

        out << "\"" << s.name << "\",\"" << s.ref << "\"," << runs << ","
            << ok << "/" << runs << "," << std::fixed << std::setprecision(4) << avg << ","
            << mi.timestamp << "," << CsvSafe(mi.computer) << "," << CsvSafe(mi.cpu) << ","
            << mi.cpuMHz << "," << mi.physicalCores << "," << mi.logicalThreads << ","
            << std::setprecision(1) << mi.ramGB << "," << CsvSafe(mi.os) << ","
            << CsvSafe(mi.compiler) << "," << CsvSafe(library) << "\n";
    }

    std::string report = ReportName(csv);
    std::ofstream rep(report);
    rep << "Tan cong cau ket thuoc tinh tren cac he ma hoa CP-ABE khong pairing\n"
        << "Tai lap Muc 3 cua:\n"
        << "  P.T. Le, H.Q. Le, V.C. Trinh, \"Several Attacks on Attribute-based\n"
        << "  Encryption Schemes\", Comput. Mater. Contin., 2025.\n"
        << "===========================================================\n\n"
        << "[Cau hinh may]\n" << machine << "\n"
        << "[Noi dung minh hoa]\n"
        << "Voi moi he ma hoa, nha cap quyen chay KeyGen trung thuc; Bob co khoa cho\n"
        << "thuoc tinh {i,j}, Alice chi co {i}. Hai nguoi dung cau ket che ra khoa\n"
        << "thuoc tinh j cho Alice. Cot \"Gia mao==that\" dem so lan khoa gia mao\n"
        << "trung dung khoa ma nha cap quyen le ra cap cho Alice, tuc tan cong\n"
        << "thanh cong. Moi phep tinh deu mod p (bac cua secp256r1).\n"
        << "Tan cong(us) = thoi gian che mot khoa thuoc tinh (micro giay).\n\n"
        << "[Ket qua]\n" << table.str()
        << "\nKet luan: moi khoa gia mao deu trung mot khoa that, nen ca ba he ma hoa\n"
        << "deu bi tan cong cau ket thuoc tinh, dung nhu bai bao chi ra.\n";

    std::cout << "\n" << (allok ? "Tat ca tan cong thanh cong o moi lan chay."
                                : "CANH BAO: mot so lan khong khop - kiem tra ban build.")
              << "\nKet qua da luu tai:\n  " << csv << "\n  " << report << "\n";
    return allok ? 0 : 2;
}
