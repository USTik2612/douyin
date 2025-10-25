// ========================== main_61.cpp ==========================
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cinttypes>
#include <cstdarg>
#include <cstring>
#include <cerrno>
#include <time.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <atomic>
#include <thread>
#include <mutex>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <chrono>
#include <deque>
#include <array>
#include <iomanip>
#include <dlfcn.h>
#include <link.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/syscall.h>

extern "C" int my_memcmp_impl(const void* s1, const void* s2, size_t n); // forward

extern "C" int my_cmp_stub(const void* a, const void* b, size_t n) {
    return my_memcmp_impl(a, b, n);
}


// forward decl for retry delay switch
static inline int get_retry_delay_ms();
static inline bool sw_memcmp_passthru();

static bool force_write_verifyresult_success(uintptr_t a1_base);
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001
#endif
#include <signal.h>
#include <ucontext.h>
#include <dirent.h>
#include <android/log.h>
#include <android/dlext.h>
#include <jni.h>
#include <elf.h>
#include <setjmp.h>
#include <type_traits>
#include "zygisk.hpp"
static inline bool file_exists_(const char* p){ return access(p, F_OK)==0; }

// ==== main_47 helpers (injected) ====
// [dedup] file_exists_ later duplicate removed
static inline bool bypass_on()      { return file_exists_("/data/local/tmp/zygisk_obs.bypass"); }
static inline bool ignore_domain_on(){ return file_exists_("/data/local/tmp/zygisk_obs.ignore_domain"); }
// [fix] removed duplicate ElfRanges (kept MAIN45 version)
// struct ElfRanges { uintptr_t start=0, end=0; };
// [fix-end]
// [fix] removed duplicate get_lib_range_by_iter (kept MAIN45 version)
// Local guarded write (keeps your global write_ptr_guarded untouched)

static inline bool allow_cronet_inline_hooks(){
    return access("/data/local/tmp/zygisk_obs.allow_cronet_inline", F_OK)==0;
}
static inline bool allow_final_cmp_hooks(){
    if (allow_cronet_inline_hooks()) return true;
    return access("/data/local/tmp/zygisk_obs.allow_final_cmp_hooks", F_OK)==0;
}


// main_45 forward decls
static bool write_ptr_guarded(void** slot, void* newp);
// ==== main_45: ELF RELA helpers (precise JUMP_SLOT patch) ====


// ===== [VENEER PATCH | minimal add-on | safe to paste once] =====
#ifndef ZYGISK_OBS_VENEERS_DEFINED
#define ZYGISK_OBS_VENEERS_DEFINED
#include <stddef.h>
// ==== [FIX-LINK] provide concrete definitions for orig_* and resolve via RTLD_NEXT ====
#ifndef ZYGISK_OBS_ORIG_CMPS_DEFINED
#define ZYGISK_OBS_ORIG_CMPS_DEFINED
#include <dlfcn.h>
#include <stddef.h>

extern "C" {
int (*orig_memcmp)(const void*, const void*, size_t)                      = nullptr;
int (*orig_OPENSSL_memcmp)(const void*, const void*, size_t)              = nullptr;
int (*orig_CRYPTO_memcmp)(const void*, const void*, size_t)               = nullptr;
int (*orig_timingsafe_bcmp)(const void*, const void*, size_t)             = nullptr;
int (*orig___memcmp_chk)(const void*, const void*, size_t, size_t)        = nullptr;
int (*orig_bcmp)(const void*, const void*, size_t)                        = nullptr;
}

__attribute__((constructor))
static void __zyg_obs_resolve_orig_cmps_once() {
    void* h_next = RTLD_NEXT;
    if (!orig_memcmp)          orig_memcmp          = (int(*)(const void*,const void*,size_t))dlsym(h_next, "memcmp");
    if (!orig_OPENSSL_memcmp)  orig_OPENSSL_memcmp  = (int(*)(const void*,const void*,size_t))dlsym(h_next, "OPENSSL_memcmp");
    if (!orig_CRYPTO_memcmp)   orig_CRYPTO_memcmp   = (int(*)(const void*,const void*,size_t))dlsym(h_next, "CRYPTO_memcmp");
    if (!orig_timingsafe_bcmp) orig_timingsafe_bcmp = (int(*)(const void*,const void*,size_t))dlsym(h_next, "timingsafe_bcmp");
    if (!orig___memcmp_chk)    orig___memcmp_chk    = (int(*)(const void*,const void*,size_t,size_t))dlsym(h_next, "__memcmp_chk");
    if (!orig_bcmp)            orig_bcmp            = (int(*)(const void*,const void*,size_t))dlsym(h_next, "bcmp");
}
#endif // ZYGISK_OBS_ORIG_CMPS_DEFINED
// ==== [END FIX-LINK] ====

extern "C" {
// 声明你已有的“实现函数”（GOT 会落到 veneer，再跳到这些）
int my_memcmp(const void* s1, const void* s2, size_t n);
int my_OPENSSL_memcmp(const void* s1, const void* s2, size_t n);
int my_CRYPTO_memcmp(const void* s1, const void* s2, size_t n);
int my_timingsafe_bcmp(const void* s1, const void* s2, size_t n);

// AArch64 稳定落点 veneer（noinline，避免合并/内联影响间接跳转稳定性）
__attribute__((noinline))
int memcmp_veneer(const void* s1, const void* s2, size_t n) {
    return my_memcmp(s1, s2, n);
}

__attribute__((noinline))
int OPENSSL_memcmp_veneer(const void* s1, const void* s2, size_t n) {
    return my_OPENSSL_memcmp(s1, s2, n);
}

__attribute__((noinline))
int CRYPTO_memcmp_veneer(const void* s1, const void* s2, size_t n) {
    return my_CRYPTO_memcmp(s1, s2, n);
}

__attribute__((noinline))
int timingsafe_bcmp_veneer(const void* s1, const void* s2, size_t n) {
    return my_timingsafe_bcmp(s1, s2, n);
}
} // extern "C"
#endif
// ===== [END VENEER PATCH] =====

#ifndef MAIN45_ELF_HELPERS_ADDED
#define MAIN45_ELF_HELPERS_ADDED
struct ElfRanges { uintptr_t start=0, end=0; };

static bool get_lib_range_by_iter(const char* so, ElfRanges& r){
    struct Ctx { const char* name; ElfRanges* r; } ctx{so,&r};
    auto cb = [](dl_phdr_info* info, size_t, void* data)->int{
        Ctx* c = (Ctx*)data;
        if (!info->dlpi_name) return 0;
        const char* bn = strrchr(info->dlpi_name,'/');
        bn = bn ? bn+1 : info->dlpi_name;
        if (strcmp(bn, c->name)==0){
            uintptr_t base=(uintptr_t)info->dlpi_addr, lo=(uintptr_t)-1, hi=0;
            for (int i=0;i<info->dlpi_phnum;i++){
                if (info->dlpi_phdr[i].p_type==PT_LOAD){
                    uintptr_t seg_lo = base + info->dlpi_phdr[i].p_vaddr;
                    uintptr_t seg_hi = seg_lo + info->dlpi_phdr[i].p_memsz;
                    if (seg_lo < lo) lo = seg_lo;
                    if (seg_hi > hi) hi = seg_hi;
                }
            }
            c->r->start = lo; c->r->end = hi; return 1;
        }
        return 0;
    };
    dl_iterate_phdr(cb, &ctx);
    return r.start && r.end>r.start;
}

static size_t patch_rela_jump_slots(uintptr_t base,
                                    const char* libname,
                                    const char* const * names,
                                    void* const* expects,
                                    void* const* repls,
                                    size_t n_syms,
                                    bool dryrun){
    size_t patched=0, probed=0;
    Elf64_Ehdr* eh = (Elf64_Ehdr*)base;
    if (!eh) return 0;
    Elf64_Phdr* ph = (Elf64_Phdr*)(base + eh->e_phoff);
    uintptr_t dyn=0, dynsz=0;
    for (int i=0;i<eh->e_phnum;i++){
        if (ph[i].p_type==PT_DYNAMIC){ dyn = base + ph[i].p_vaddr; dynsz = ph[i].p_memsz; break; }
    }
    if (!dyn || !dynsz) return 0;
    Elf64_Dyn* d=(Elf64_Dyn*)dyn;
    uintptr_t symtab=0, strtab=0, jmprel=0; size_t pltrelsz=0;
    uintptr_t rela=0; size_t relasz=0;
    for (; d->d_tag!=DT_NULL; ++d){
        switch(d->d_tag){
            case DT_SYMTAB:   symtab = base + d->d_un.d_ptr; break;
            case DT_STRTAB:   strtab = base + d->d_un.d_ptr; break;
            case DT_JMPREL:   jmprel = base + d->d_un.d_ptr; break;
            case DT_PLTRELSZ: pltrelsz = d->d_un.d_val; break;
            case DT_RELA:     rela   = base + d->d_un.d_ptr; break;
            case DT_RELASZ:   relasz = d->d_un.d_val; break;
            default: break;
        }
    }
    auto walk = [&](uintptr_t rela_addr, size_t sz){
        if (!rela_addr || !sz || !symtab || !strtab) return;
        size_t cnt = sz/sizeof(Elf64_Rela);
        auto* arr  = (Elf64_Rela*)rela_addr;
        for (size_t i=0;i<cnt;i++){
#if defined(__aarch64__)
            unsigned type=ELF64_R_TYPE(arr[i].r_info);
            if (type!=R_AARCH64_JUMP_SLOT && type!=R_AARCH64_GLOB_DAT) continue;
#endif
            Elf64_Sym* sym = &((Elf64_Sym*)symtab)[ELF64_R_SYM(arr[i].r_info)];
            const char* sname = (const char*)(strtab + sym->st_name);
            if (!sname) continue;
            for (size_t k=0;k<n_syms;k++){
                if (!names[k] || !expects[k] || !repls[k]) continue;
                if (strcmp(sname, names[k])!=0) continue;
                void** slot = (void**)(base + arr[i].r_offset);
                void*  cur  = __atomic_load_n(slot, __ATOMIC_SEQ_CST);
                bool ok_old = (cur == expects[k]);
                void* __chk = dlsym(RTLD_DEFAULT,"__memcmp_chk"); if (!ok_old && strcmp(names[k],"memcmp")==0 && __chk && cur==__chk) ok_old=true;
                __android_log_print(ANDROID_LOG_INFO,"zygisk_obs",
                    "[GOT.rela] %s slot=%p name=%s cur=%p expect=%p repl=%p | ok_old=%d %s",
                    libname, slot, sname, cur, expects[k], repls[k], ok_old, dryrun?"DRYRUN":"WRITE");
                probed++;
                if (!ok_old) continue;
                if (dryrun) { patched++; continue; }
                if (write_ptr_guarded(slot, repls[k])) patched++;
                else __android_log_print(ANDROID_LOG_WARN,"zygisk_obs","[GOT.rela] write_ptr_guarded FAIL slot=%p", slot);
            }
        }
    };
    walk(jmprel, pltrelsz);
    walk(rela,   relasz);
    __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT.rela] %s probed=%zu patched=%zu", libname, probed, patched);
    return patched;
}
#endif


extern "C" void obs39_trigger_install_if_ready();

extern "C" const char* get_process_name_safe();

#ifndef LOG_TAG

// P1: cronet GOT 安装总闸（运行时文件：/data/local/tmp/zygisk_obs.no_cronet_got）
static inline bool sw_no_cronet_got() {
    return access("/data/local/tmp/zygisk_obs.no_cronet_got", F_OK) == 0;
}
#define LOG_TAG "zygisk_obs"
#endif
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
static bool write_ptr_guarded_local(void** slot, void* to){
    if (!slot) return false;
    const size_t SZ = sizeof(void*);
    uintptr_t addr = (uintptr_t)slot;
    long pagesz = sysconf(_SC_PAGESIZE);
    if (pagesz <= 0) pagesz = 4096;

    uintptr_t page_lo = addr & ~(uintptr_t)(pagesz - 1);
    uintptr_t page_hi = ((addr + SZ - 1) & ~(uintptr_t)(pagesz - 1));
    size_t span = (page_hi - page_lo) + pagesz;

    if (mprotect((void*)page_lo, span, PROT_READ | PROT_WRITE) != 0){
        LOGW("[GATE] mprotect RW fail slot=%p errno=%d", slot, errno);
        return false;
    }

    void* oldv = __atomic_load_n(slot, __ATOMIC_SEQ_CST);
    __atomic_store_n(slot, to, __ATOMIC_SEQ_CST);

    (void)mprotect((void*)page_lo, span, PROT_READ);
    LOGI("[GATE] write slot %p : %p -> %p", slot, oldv, to);
    return true;
}
#define LOGV(...) __android_log_print(ANDROID_LOG_VERBOSE, LOG_TAG, __VA_ARGS__)
static bool install_vcn_gateway_patch_once_local(bool dryrun);
// ---------- 前置声明 ----------
extern "C" int my_CRYPTO_memcmp(const void* s1, const void* s2, size_t n);
extern "C" int my_OPENSSL_memcmp(const void* s1, const void* s2, size_t n);
extern "C" int my_timingsafe_bcmp(const void* s1, const void* s2, size_t n);
extern "C" int my_memcmp(const void* s1, const void* s2, size_t n);

// v2 inline hooks（Dobby）需要的前置声明
extern "C" int64_t my_v2_post_entry(int64_t a1, int64_t a2, int64_t* a3);
extern "C" int64_t my_v2_post_body(void* lr, int64_t a1, int64_t a2, int64_t* a3);
extern "C" int      my_v2_cb(void* ctx);

// -------------------- 全局态 --------------------
static zygisk::Api* g_api = nullptr;
static JNIEnv* g_env = nullptr;
static std::atomic<int> g_module_dir_fd{-1};

static std::atomic<uintptr_t> g_cronet_base{0};       // libsscronet.so 在 /proc/self/maps 的起始
static std::atomic<uintptr_t> g_cronet_text_lo{0}, g_cronet_text_hi{0}; // 可执行段范围

static std::atomic<uintptr_t> g_v2_post_addr{0};
static std::atomic<uintptr_t> g_v2_cb_addr{0};

static std::atomic<bool> g_watchdog_started{false};
static std::atomic<bool> g_watch_loop_started{false};

// once-guards
static std::atomic<bool> g_v2_inline_done{false};
static std::atomic<bool> g_vcn_got_done{false};
static std::atomic<bool> g_cronet_got_done{false};

// ==== [A1] GOT install state (slots & last ts) ====
static std::atomic<uint32_t> g_got_slots{0};       // 已命中的 GOT 槽位数
static std::atomic<uint64_t> g_last_got_ts{0};     // 最近一次成功安装时间戳(ms)




static void try_install_hook_final_1fc160_no_window();
static void try_install_optional_global_shortcuts();
static void maybe_hook_X509_check_host();


static std::atomic<uint64_t> g_next_retry_ms{0};
static inline uint64_t now_monotonic_ms(){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec*1000ull + (uint64_t)ts.tv_nsec/1000000ull; }
static void retry_cronet_got_if_needed(){
    if (g_cronet_got_done.load()) return;
    uint64_t due = g_next_retry_ms.load();
    uint64_t now = now_monotonic_ms();
    if (due && now < due) return;
    bool allow = file_exists_("/data/local/tmp/zygisk_obs.allow_got");
    if (!allow) return;
    __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT] retry installer tick");
    if (void* p = dlsym(RTLD_DEFAULT, "run_install_cronet_got_cmp")) ((void(*)())p)();
    if (!g_cronet_got_done.load()){
        g_next_retry_ms.store(now + get_retry_delay_ms());
    }


}
// 崩溃面包屑
static std::atomic<void**> g_last_slot{nullptr};
static std::atomic<void*>  g_last_target{nullptr};

// v2_post 最近 a1（观测）
static std::atomic<int64_t> g_last_v2_a1{0};
static std::atomic<int64_t> g_last_v2_ret{0};

// -------------------- 小工具 --------------------
template<typename Fn>
static bool do_once(std::atomic<bool>& flag, const char* name, Fn&& fn) {
    bool expected = false;
    if (!flag.compare_exchange_strong(expected, true)) {
        LOGI("[once] %s already done; skip", name);
        return false;
    }
    LOGI("[once] %s begin", name);
    fn();
    LOGI("[once] %s end", name);
    return true;
}

static uint64_t now_ms(){
    using namespace std::chrono;
    return duration_cast<std::chrono::milliseconds>(steady_clock::now().time_since_epoch()).count();
}
static inline bool path_exists(const char* p){ struct stat st{}; return stat(p,&st)==0; }
static int read_int_file(const char* p, int defv){ std::ifstream fi(p); if(!fi.good()) return defv; int v=defv; fi>>v; return v; }
static uintptr_t read_hex_file(const char* p, uintptr_t defv){ std::ifstream fi(p); if(!fi.good()) return defv; uintptr_t v=defv; fi>>std::hex>>v; return v; }
static std::string read_str_file(const char* p){ std::ifstream fi(p); if(!fi.good()) return {}; std::string s; std::getline(fi,s); return s; }
static inline const char* base_name(const char* path){
    if (!path) return "?";
    const char* slash = strrchr(path, '/'); return slash? slash+1 : path;
}
static inline uint64_t fnv1a64(const void* p, size_t n){ const uint8_t* b=(const uint8_t*)p; uint64_t h=1469598103934665603ull; for(size_t i=0;i<n;i++){ h^=b[i]; h*=1099511628211ull;} return h; }

// -------------------- 日志缓冲与去重（保留原能力） --------------------
struct RecentKey{ uint64_t h1,h2; bool operator==(const RecentKey&o)const{return h1==o.h1 && h2==o.h2;} };
struct RecentKeyHash{ size_t operator()(const RecentKey&k)const{ return (size_t)(k.h1 ^ (k.h2<<1)); } };
static RecentKey make_recent_key(const void* a,const void* b,size_t n){ return RecentKey{fnv1a64(a,n), fnv1a64(b,n)}; }

class LogGate{
    struct S{ uint64_t last=0; int tokens=1; int in_win_cnt=0; uint64_t win_id=0; };
    std::unordered_map<std::string,S> m_;
    int refill_ms_=2000; int burst_=1; int win_cap_=3;
public:
    LogGate()=default; LogGate(int r,int b,int w):refill_ms_(r),burst_(b),win_cap_(w){}
    void reconfig(int r,int b,int w){ refill_ms_=r, burst_=b, win_cap_=w; }
    bool allow(const std::string& key, uint64_t now, uint64_t cur_win){
        auto& s=m_[key]; if(s.win_id!=cur_win){ s.win_id=cur_win; s.in_win_cnt=0; }
        if(s.in_win_cnt>=win_cap_) return false;
        if(now - s.last >= (uint64_t)refill_ms_){ int add=(int)((now-s.last)/(uint64_t)refill_ms_); s.tokens=std::min(burst_, s.tokens+add); s.last=now; }
        if(s.tokens<=0) return false; s.tokens--; s.in_win_cnt++; return true;
    }
};

class RecentSet{
    std::unordered_map<RecentKey,uint64_t,RecentKeyHash> m_;
    std::deque<RecentKey> order_; size_t cap_;
public:
    explicit RecentSet(size_t cap=512):cap_(cap){}
    bool seen_or_add(const RecentKey&k,uint64_t){ auto it=m_.find(k); if(it!=m_.end()) return true; if(order_.size()>=cap_){ auto old=order_.front(); order_.pop_front(); m_.erase(old);} order_.push_back(k); m_[k]=0; return false; }
};

static int g_sample_ms = 2000, g_evp_sample_ms=3000, g_memcmp_win_cap=3, g_hex_head=32;
static LogGate g_memcmp_gate(g_sample_ms,1,g_memcmp_win_cap);
static LogGate g_probe_gate(g_evp_sample_ms,1,1);
static RecentSet g_recent_ab(512);
static std::deque<std::string> g_log_buffer;
static std::mutex g_buf_mtx;
static std::atomic<bool> g_log_thread_running{false};
static std::atomic<uint64_t> g_drop_count{0};
static bool g_dedupe_on=false, g_trace_ret_on=false, g_trace_so_on=false;

static void buffered_log(const char* fmt, ...){
    char buf[2048]; va_list ap; va_start(ap, fmt); vsnprintf(buf,sizeof(buf),fmt,ap); va_end(ap);
    std::lock_guard<std::mutex> lk(g_buf_mtx);
    if (g_log_buffer.size()>=1000){ g_log_buffer.pop_front(); g_drop_count++; }
    g_log_buffer.emplace_back(buf);
    if (g_log_buffer.size()==1) LOGI("%s", buf);
}
static void log_flush_thread(){
    while(g_log_thread_running.load()){
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        std::vector<std::string> batch;
        {
            std::lock_guard<std::mutex> lk(g_buf_mtx);
            if (g_log_buffer.empty()) continue;
            size_t n = std::min<size_t>(20, g_log_buffer.size());
            batch.reserve(n);
            for(size_t i=0;i<n;i++){ batch.push_back(std::move(g_log_buffer.front())); g_log_buffer.pop_front(); }
        }
        for (auto& s : batch) LOGI("%s", s.c_str());
        if (g_drop_count.load()>0){ uint64_t d=g_drop_count.exchange(0); LOGI("[log] dropped=%llu",(unsigned long long)d); }
    }
}
static void reload_log_params_once(){
    static std::atomic<bool> inited{false};
    if (inited.exchange(true)) return;
    g_sample_ms      = read_int_file("/data/local/tmp/zygisk_obs.sample_ms", 2000);
    g_memcmp_win_cap = read_int_file("/data/local/tmp/zygisk_obs.memcmp_win_cap", 3);
    g_hex_head       = read_int_file("/data/local/tmp/zygisk_obs.hex_head", 32);
    g_evp_sample_ms  = read_int_file("/data/local/tmp/zygisk_obs.evp_sample_ms", 3000);
    g_memcmp_gate.reconfig(g_sample_ms,1,g_memcmp_win_cap);
    g_probe_gate.reconfig(g_evp_sample_ms,1,1);
    if (!g_log_thread_running.exchange(true)) std::thread(log_flush_thread).detach();
    g_dedupe_on    = (0 == access("/data/local/tmp/zygisk_obs.dedupe",    F_OK));
    g_trace_ret_on = (0 == access("/data/local/tmp/zygisk_obs.trace_ret", F_OK));
    g_trace_so_on  = (0 == access("/data/local/tmp/zygisk_obs.trace_so",  F_OK));
}

// ------------------- 硬去重（保留原能力） -------------------
struct ProbeKey2 {
    uint64_t head_hash;
    const void* so_base;
    uint64_t so_off;
    uint32_t tag;
    bool operator==(const ProbeKey2& o) const {
        return head_hash==o.head_hash && so_base==o.so_base && so_off==o.so_off && tag==o.tag;
    }
};
struct KeyHash2 {
    size_t operator()(ProbeKey2 const& k) const noexcept {
        return (size_t)k.head_hash ^ (size_t)k.so_base ^ (size_t)(k.so_off*1315423911u) ^ (size_t)(k.tag*2654435761u);
    }
};
struct DedupeItem2 {
    uint64_t first_ts_ms=0;
    uint64_t last_ts_ms=0;
    uint32_t first_printed=0;
    uint32_t repeats=0;
    int last_ret=0;
    std::string first_line;
};
static std::mutex g_dedupe2_mu;
static std::unordered_map<ProbeKey2, DedupeItem2, KeyHash2> g_dedupe2;
static uint32_t g_dedupe2_max_buckets = 4096;
static uint64_t g_dedupe2_flush_ms = 350;

static bool addr_to_so_off(uintptr_t pc, std::string& so_name, void** so_base, uintptr_t& off) {
    Dl_info dli{}; if (!dladdr((void*)pc, &dli) || !dli.dli_fbase) return false;
    *so_base = dli.dli_fbase;
    so_name = base_name(dli.dli_fname);
    off = (uintptr_t)pc - (uintptr_t)dli.dli_fbase;
    return true;
}
static void dedupe2_record_or_merge(const uint8_t head[32],
                                    uintptr_t base_key,
                                    uint32_t tag,
                                    int ret_for_line,
                                    uintptr_t caller_pc,
                                    const char* full_line)
{
    (void)base_key;
    if (!g_dedupe_on){ LOGI("%s", full_line); return; }

    void* so_base=nullptr; std::string son; uintptr_t off=0;
    if (!addr_to_so_off(caller_pc, son, &so_base, off)){
        LOGI("%s", full_line);
        return;
    }
    uint64_t hh = fnv1a64(head, 32);
    ProbeKey2 key{hh, so_base, off, tag};

    uint64_t now = now_ms();
    if (g_dedupe2_flush_ms==350){
        int ms = read_int_file("/data/local/tmp/zygisk_obs.sample_ms", 2000);
        g_dedupe2_flush_ms = std::max<uint64_t>(200, (uint64_t)std::min(1000, ms/4));
        g_dedupe2_max_buckets = (uint32_t)read_int_file("/data/local/tmp/zygisk_obs.dedupe_buckets", 4096);
    }

    std::lock_guard<std::mutex> lk(g_dedupe2_mu);
    auto it = g_dedupe2.find(key);
    if (it==g_dedupe2.end()){
        if (g_dedupe2.size() >= g_dedupe2_max_buckets){
            std::vector<std::pair<ProbeKey2,uint64_t>> ages; ages.reserve(g_dedupe2.size());
            for (auto& kv : g_dedupe2) ages.emplace_back(kv.first, kv.second.first_ts_ms);
            std::sort(ages.begin(), ages.end(), [](auto&a,auto&b){return a.second<b.second;});
            size_t to_del = std::max<size_t>(1, g_dedupe2.size()/10);
            for (size_t i=0;i<to_del;i++) g_dedupe2.erase(ages[i].first);
        }
        DedupeItem2 di; di.first_ts_ms=di.last_ts_ms=now; di.first_printed=1; di.repeats=0; di.last_ret=ret_for_line; di.first_line=full_line;
        g_dedupe2.emplace(key, std::move(di));
        LOGI("%s", full_line);
        return;
    }
    DedupeItem2& di = it->second;
    di.repeats++;
    bool timeout = (now - di.last_ts_ms) >= g_dedupe2_flush_ms;
    bool ret_changed = (ret_for_line != di.last_ret);
    if (timeout || ret_changed){
        LOGI("[dedupe] repeats suppressed: %u | %s", di.repeats, di.first_line.c_str());
        di.repeats = 0;
        di.last_ts_ms = now;
        di.last_ret = ret_for_line;
        di.first_line = full_line;
    }
}

// ------------------- Segv handler -------------------
static void segv_handler(int sig, siginfo_t* info, void*){
    void** last_slot = g_last_slot.load(); void* last_tgt = g_last_target.load();
    LOGE("[SEGV] sig=%d addr=%p last_slot=%p last_target=%p", sig, info?info->si_addr:nullptr, last_slot, last_tgt);
    if (last_slot) LOGE("[SEGV] slot content now=%p", *last_slot);
    signal(SIGSEGV, SIG_DFL); signal(SIGBUS, SIG_DFL);
}
static void install_segv_handler(){
    struct sigaction sa{}; sa.sa_sigaction=segv_handler; sigemptyset(&sa.sa_mask); sa.sa_flags=SA_SIGINFO|SA_RESTART;
    sigaction(SIGSEGV,&sa,nullptr); sigaction(SIGBUS,&sa,nullptr);
    LOGI("[boot] segv handler installed");
}

// ------------------- MTE-friendly mprotect wrappers -------------------
#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif
static bool make_page_rw(void* addr){
    uintptr_t pg = (uintptr_t)addr & ~((uintptr_t)0xFFF);
    int prot = PROT_READ | PROT_WRITE;
#if defined(__aarch64__)
    prot |= PROT_MTE;
#endif
    return mprotect((void*)pg, 0x1000, prot)==0;
}
static bool restore_page_ro(void* addr){
    uintptr_t pg = (uintptr_t)addr & ~((uintptr_t)0xFFF);
    int prot = PROT_READ;
#if defined(__aarch64__)
    prot |= PROT_MTE;
#endif
    return mprotect((void*)pg, 0x1000, prot)==0;
}
static bool write_ptr_guarded(void** slot, void* target){
    if(!slot){ LOGW("[got] null slot"); return false; }
    if(((uintptr_t)slot % sizeof(void*))!=0){ LOGW("[got] misaligned slot %p", slot); return false; }
    void* oldv = *slot; if(!oldv){ LOGW("[got] empty slot %p", slot); return false; }
    g_last_slot.store(slot, std::memory_order_relaxed);
    g_last_target.store(target, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    if(!make_page_rw(slot)) { LOGW("[mem] mprotect rw failed slot=%p", slot); return false; }
    __sync_synchronize();
    *slot = target;
    __sync_synchronize();
#if defined(__aarch64__)
    __builtin___clear_cache((char*)slot, (char*)slot+sizeof(void*));
#endif
    (void)restore_page_ro(slot);
    std::atomic_thread_fence(std::memory_order_release);
    LOGI("[got] %p : %p -> %p", slot, oldv, target);
    return true;
}
static inline bool write_ptr(void* dst, void* val){ return write_ptr_guarded((void**)dst, val); }

// ------------------- libc/crypto compares：原函数指针 -------------------
static int (*orig_libc_memcmp)(const void*, const void*, size_t) = nullptr;
static int (*orig_libc___memcmp_chk)(const void*, const void*, size_t, size_t) = nullptr;
static int (*orig_libc_bcmp)(const void*, const void*, size_t) = nullptr;
static int (*orig_libc_timingsafe_bcmp)(const void*, const void*, size_t) = nullptr;

static int (*orig_crypto_CRYPTO_memcmp)(const void*, const void*, size_t) = nullptr;
static int (*orig_crypto_OPENSSL_memcmp)(const void*, const void*, size_t) = nullptr;
static int (*orig_crypto_timingsafe_bcmp)(const void*, const void*, size_t) = nullptr;

static void resolve_libc_compares(){
    void* hlibc = dlopen("libc.so", RTLD_NOW|RTLD_NOLOAD);
    if(!hlibc) hlibc = dlopen("libc.so", RTLD_NOW);
    if(!hlibc){ LOGW("[libc] dlopen libc.so failed: %s", dlerror()); return; }
    orig_libc_memcmp = (int(*)(const void*,const void*,size_t))dlsym(hlibc,"memcmp");
    orig_libc___memcmp_chk = (int(*)(const void*,const void*,size_t,size_t))dlsym(hlibc,"__memcmp_chk");
    orig_libc_bcmp   = (int(*)(const void*,const void*,size_t))dlsym(hlibc,"bcmp");
    orig_libc_timingsafe_bcmp = (int(*)(const void*,const void*,size_t))dlsym(hlibc,"timingsafe_bcmp");
    LOGI("[libc] memcmp=%p __memcmp_chk=%p bcmp=%p timingsafe_bcmp=%p",
         (void*)orig_libc_memcmp,(void*)orig_libc___memcmp_chk,(void*)orig_libc_bcmp,(void*)orig_libc_timingsafe_bcmp);
}

// ------------------- Cronet text range 解析 -------------------
static int phdr_enum_callback(struct dl_phdr_info* info, size_t, void*){
    if (!info || !info->dlpi_name) return 0;
    const char* nm = info->dlpi_name;
    if (!nm || !strstr(nm, "libsscronet.so")) return 0;
    uintptr_t lo=0, hi=0;
    for (int i=0;i<info->dlpi_phnum;i++){
        const ElfW(Phdr)& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        if (!(ph.p_flags & PF_X)) continue;
        uintptr_t seg_lo = info->dlpi_addr + ph.p_vaddr;
        uintptr_t seg_hi = seg_lo + ph.p_memsz;
        if (!lo || seg_lo < lo) lo = seg_lo;
        if (seg_hi > hi) hi = seg_hi;
    }
    if (lo && hi && hi>lo){
        g_cronet_text_lo.store(lo);
        g_cronet_text_hi.store(hi);
        LOGI("[cronet.text] [%p, %p)", (void*)lo, (void*)hi);
    }
    return 0;
}
static void refresh_cronet_text_range_once(){
    static std::atomic<bool> done{false};
    if (done.load()) return;
    done.store(true);
    // legacy no-op: base/text handled by refresh_cronet_ranges_with_retry()
}


// ====== [PATCH1-added] cronet base/text refresh (ELF base vs text) ======
static bool get_module_base_and_text(const char* soname_substr,
                                     void** base, void** text_lo, void** text_hi) {
    struct Ctx { const char* sub; void** base; void** lo; void** hi; bool hit=false; } ctx{soname_substr, base, text_lo, text_hi, false};
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* data){
        auto* c = (Ctx*)data;
        if (!info->dlpi_name || !strstr(info->dlpi_name, c->sub)) return 0;
        uintptr_t b = (uintptr_t)info->dlpi_addr;
        uintptr_t lo = UINTPTR_MAX, hi = 0;
        for (int i=0;i<info->dlpi_phnum;i++){
            const auto& ph = info->dlpi_phdr[i];
            if (ph.p_type != PT_LOAD) continue;
            uintptr_t seg_lo = b + ph.p_vaddr;
            uintptr_t seg_hi = seg_lo + ph.p_memsz;
            if (seg_lo < lo) lo = seg_lo;
            if (seg_hi > hi) hi = seg_hi;
        }
        if (lo < hi) {
            *c->base = (void*)b;
            *c->lo   = (void*)lo;
            *c->hi   = (void*)hi;
            c->hit = true;
            return 1;
        }
        return 0;
    }, &ctx);
    return ctx.hit;
}

// Separate base/text and print both; RELA must use base (dlpi_addr)
static bool refresh_cronet_ranges_with_retry() {
    if (g_cronet_base.load() && g_cronet_text_lo.load() && g_cronet_text_hi.load()) return true;
    void* base=nullptr; void* lo=nullptr; void* hi=nullptr;
    for (int i=0;i<10 && (!base || !lo); ++i) {
        get_module_base_and_text("libsscronet.so", &base, &lo, &hi);
        if (!base) usleep(200*1000);
    }


    if (!base) { LOGW("[install] cronet not mapped; defer"); return false; }
    g_cronet_base.store((uintptr_t)base);
    g_cronet_text_lo.store((uintptr_t)lo);
    g_cronet_text_hi.store((uintptr_t)hi);
    LOGI("[cronet.base] %p", base);
    LOGI("[cronet.text] [%p, %p)", lo, hi);
    return true;
}
static void print_cronet_base_and_text_once(){
    static std::atomic<bool> p{false};
    if (p.exchange(true)) return;
    uintptr_t base = g_cronet_base.load();
    if (base){ __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[cronet.base] %p",(void*)base); }
    uintptr_t lo=g_cronet_text_lo.load(), hi=g_cronet_text_hi.load();
    if (lo && hi){ __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[cronet.text] [%p, %p)", (void*)lo, (void*)hi); }
}
static inline bool in_cronet_text(uintptr_t pc){
    uintptr_t lo=g_cronet_text_lo.load(), hi=g_cronet_text_hi.load();
    return lo && hi && pc>=lo && pc<hi;
}

// ------------------- 调用者分簇统计（原能力保留 + 扩展） -------------------
struct CallerStat { uint64_t cnt=0, eq=0, ne=0; };
static std::mutex g_callers_mu;
static std::unordered_map<std::string, CallerStat> g_callers;
static void acc_stat(uintptr_t pc, int r){
    Dl_info dli{}; if (!dladdr((void*)pc, &dli) || !dli.dli_fbase) return;
    const char* lib = base_name(dli.dli_fname);
    uint64_t off = (uint64_t)((uintptr_t)pc - (uintptr_t)dli.dli_fbase);
    char key[160]; snprintf(key, sizeof(key), "%s+0x%llx", lib, (unsigned long long)off);
    std::lock_guard<std::mutex> lk(g_callers_mu);
    auto& s = g_callers[key]; s.cnt++; (r==0)? s.eq++ : s.ne++;
}
static void dump_top_callers_and_clear(){
    std::vector<std::pair<std::string, CallerStat>> vec;
    { std::lock_guard<std::mutex> lk(g_callers_mu); for (auto& kv : g_callers) vec.push_back(kv); g_callers.clear(); }
    std::sort(vec.begin(), vec.end(), [](auto&a,auto&b){ return a.second.cnt > b.second.cnt; });
    size_t N = std::min<size_t>(10, vec.size());
    for (size_t i=0;i<N;i++){
        LOGI("[caller-top] %s : cnt=%llu eq=%llu ne=%llu",
             vec[i].first.c_str(),
             (unsigned long long)vec[i].second.cnt,
             (unsigned long long)vec[i].second.eq,
             (unsigned long long)vec[i].second.ne);
    }
}

// =======================================================
// [UPG-B] 三簇自动分类 + 计数
// =======================================================
enum Bucket { B_OTHER=0, B_DECIDE=1, B_TABLE=2, B_GLUE=3, B_TABLE2=4 };
struct Stat { uint32_t calls=0, eq=0, ne=0; };
static Stat g_stat[5]; // [0..4] (include B_TABLE2)

static inline bool near_off(uint32_t off, uint32_t center, uint32_t tol){ return (off > center ? (off-center) : (center-off)) <= tol; }

static bool is_glue_whitelist(uint32_t off) {
    // 你的日志里常见的一批，放宽 ±0x700。
    static const uint32_t glue_list[] = {
        0x30F478, 0x20FBD4, 0x389F94, 0x3DCA78, 0x40FA78, 0x41101C, 0x4218F4,
        0x4D9EF0, 0x4E2584, 0x4E8FF0
    };
    for (uint32_t v : glue_list) if (near_off(off, v, 0x700)) return true;
    return false;
}
static Bucket classify(uint32_t off) {
    if (near_off(off, 0x1FC110, 0x500) || near_off(off, 0x1FC160, 0x500)) return B_DECIDE;
    if (near_off(off, 0x34F06C, 0x500) || near_off(off, 0x34F054, 0x500) || near_off(off, 0x34F0E0, 0x500)
        || near_off(off, 0x345A74, 0x200)) return B_TABLE;
        if (off==0x32EC60u || off==0x32ED20u || off==0x32ED54u || off==0x2E7930u || off==0x20FBD4u || off==0x260F90u) return B_TABLE2;
    if (is_glue_whitelist(off)) return B_GLUE;
    return B_OTHER;
}

// =======================================================
// [UPG-A] 窗口内“去重+计数”：Key = win_id + caller_off + head32_sig + len
//         - 首见即时打印
//         - 窗口末尾统一汇总并清理
// =======================================================

// ---- bypass/domain helpers ----
// [fix] removed duplicate bypass_on (kept earlier file_exists_-based version)
// domain whitelist: if file exists -> treat domain ok (simple gating to avoid collateral impact)
static inline bool domain_whitelisted(){
    // You can put patterns into /data/local/tmp/zygisk_obs.domain_ok to enable domain gating.
    return access("/data/local/tmp/zygisk_obs.domain_ok", F_OK)==0;
}

static inline bool skip_1fc160_on(){
    return access("/data/local/tmp/zygisk_obs.skip_1fc160", F_OK)==0;
}

static inline bool force_hostcmp_override_on(){
    return access("/data/local/tmp/zygisk_obs.force_32ed20", F_OK)==0;
}
static inline bool force_certcmp_override_on(){
    return access("/data/local/tmp/zygisk_obs.force_certcmp", F_OK)==0;
}
// [fix] removed duplicate ignore_domain_on (kept earlier file_exists_-based version)
// window tamper flag (first-hit only)
static std::atomic<bool> g_window_tampered{false};
static std::atomic<uint32_t> g_tampered_off{0};
static std::atomic<uint64_t> g_window_id{0};
static std::atomic<bool> g_window_open{false};
static std::atomic<uint64_t> g_window_open_ts{0};
static thread_local uint64_t t_current_window = 0;
static std::atomic<bool> g_cb_seen_in_window{false};

static inline uint32_t caller_off_rel_cronet(uintptr_t pc){
    uintptr_t base = g_cronet_base.load();
    uintptr_t text_lo = g_cronet_text_lo.load();
    uintptr_t rel_base = base ? base : text_lo; // 取已知者
    if (!rel_base) return 0;
    return (uint32_t)(pc - rel_base);
}

struct AggKey {
    uint32_t win_id;
    uint32_t caller_off;
    uint64_t head32_sig;
    uint16_t len;
    bool operator==(const AggKey& o) const {
        return win_id==o.win_id && caller_off==o.caller_off && head32_sig==o.head32_sig && len==o.len;
    }
};
struct AggKeyHasher {
    size_t operator()(AggKey const& k) const noexcept {
        size_t h=0;
        h ^= (size_t)k.win_id * 16777619u;
        h ^= (size_t)k.caller_off * 2166136261u;
        h ^= (size_t)k.head32_sig;
        h ^= (size_t)k.len * 40503u;
        return h;
    }
};
struct Agg { uint32_t hits=0; int last_r=-999; };

static std::mutex g_agg_mu;
static std::unordered_map<AggKey, Agg, AggKeyHasher> g_agg;
static size_t g_agg_cap = 4096; // 简易 LRU：超过容量时淘汰最老窗口（见汇总清理）

// 为 C: RESULT_PROBE “保底出现” 准备：记录当前窗口是否已打印过 ANY32/FINAL 样本
struct SampleMark { bool any32=false; bool final32=false; };
static std::mutex g_sample_mu;
static std::unordered_map<uint64_t, SampleMark> g_sample_marks; // win_id -> mark

// 解析 final_cmp_offsets（用于 [FINAL] 标记）
static std::mutex g_final_mu;
static std::vector<uint32_t> g_final_offsets; // exact list
static void load_final_offsets_once(){
    static std::atomic<bool> done{false};
    std::string s = read_str_file("/data/local/tmp/zygisk_obs.final_cmp_offsets");
    if (s.empty()) return;
    std::vector<uint32_t> vv;
    std::stringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        // 支持 "0x1234" 或十进制
        uint32_t v=0;
        if (tok.find("0x")==0 || tok.find("0X")==0) {
            v = (uint32_t)strtoul(tok.c_str(), nullptr, 16);
        } else {
            v = (uint32_t)strtoul(tok.c_str(), nullptr, 10);
        }
        if (v) vv.push_back(v);
    }
    std::lock_guard<std::mutex> lk(g_final_mu);
    g_final_offsets.swap(vv);
}
static bool is_final_off(uint32_t off){
    std::lock_guard<std::mutex> lk(g_final_mu);
    for (auto v: g_final_offsets){
        if (off==v || near_off(off,v,0x10)) return true;
    }
    return false;
}
// ===== stable offsets union (for version jitter)
static inline bool is_stable_final_off(uint32_t off){
    switch (off) {
        case 0x1FBE88:
        case 0x1FC1BC:
        case 0x1FC160:
        case 0x260F90:
        case 0x32EC60:
        case 0x32ED20:
        case 0x32ED54:
            return true;
        default:
            return false;
    }
}

static inline bool is_host_compare_offset(uint32_t off){
    switch (off) {
        case 0x1FBE88:
        case 0x1FC1BC:
        case 0x1FC160:
            return true;
        default:
            return false;
    }
}

static inline bool is_ascii_config_offset(uint32_t off){
    return off == 0x2E795C || off == 0x345A74;
}

static inline bool is_ssl_pin_offset(uint32_t off){
    if (off == 0x260F90u) return true;
    if (is_ascii_config_offset(off)) return false;
    if (is_stable_final_off(off)) {
        return true;
    }
    return is_final_off(off);
}


// 打开窗口/关闭窗口（保留原能力 + 扩展汇总打印）
static void window_open_tag_ctx(const char* who, void* pc, uintptr_t ctx){
    g_window_open.store(true);
    g_window_open_ts.store(now_ms());
    t_current_window = ++g_window_id;
    g_cb_seen_in_window.store(false);
    g_window_tampered.store(false);
    g_tampered_off.store(0);
    // 初始化窗口采样标记
    {
        std::lock_guard<std::mutex> lk(g_sample_mu);
        g_sample_marks[t_current_window] = SampleMark{};
    }
    LOGI("[win=%llu] OPEN by %s @ %p ctx=%p", (unsigned long long)t_current_window, who, pc, (void*)ctx);
}
static void end_window_with_reason(const char* reason){
    bool was = g_window_open.exchange(false);
    if (was){
        uint64_t wid = g_window_id.load();
        uint64_t dur = now_ms() - g_window_open_ts.load();

        // [UPG-A] 窗口末尾刷汇总
        {
            std::lock_guard<std::mutex> lk(g_agg_mu);
            for (auto it = g_agg.begin(); it != g_agg.end(); ){
                if (it->first.win_id == wid){
                    if (it->second.hits>1) LOGI("[dedupe] repeats suppressed: %u | caller=+0x%x len=%u first8=%016llx | hits=%u last_r=%d", it->second.hits-1,
                         it->first.caller_off, it->first.len,
                         (unsigned long long)it->first.head32_sig, it->second.hits, it->second.last_r);
                    it = g_agg.erase(it);
                } else {
                    ++it;
                }
            }
        }
        // [UPG-B] 簇统计输出
        LOGI("[cluster] decide: calls=%u eq=%u ne=%u", g_stat[B_DECIDE].calls, g_stat[B_DECIDE].eq, g_stat[B_DECIDE].ne);
        LOGI("[cluster] table : calls=%u eq=%u ne=%u", g_stat[B_TABLE ].calls, g_stat[B_TABLE ].eq, g_stat[B_TABLE ].ne);
        LOGI("[cluster] table2: calls=%u eq=%u ne=%u", g_stat[B_TABLE2].calls, g_stat[B_TABLE2].eq, g_stat[B_TABLE2].ne);
        LOGI("[win=%llu] CLOSE (%s) r=%lld (%s) decide:{calls=%u eq=%u ne=%u} table:{calls=%u eq=%u ne=%u} table2:{calls=%u eq=%u ne=%u} glue:{calls=%u eq=%u ne=%u}",
             (unsigned long long)wid, reason, (long long)g_last_v2_ret.load(), (g_last_v2_ret.load()>0?"PASS":(g_last_v2_ret.load()==0?"MISS":"ERR")),
             g_stat[B_DECIDE].calls, g_stat[B_DECIDE].eq, g_stat[B_DECIDE].ne,
             g_stat[B_TABLE ].calls, g_stat[B_TABLE ].eq, g_stat[B_TABLE ].ne,
             g_stat[B_TABLE2].calls, g_stat[B_TABLE2].eq, g_stat[B_TABLE2].ne,
             g_stat[B_GLUE  ].calls, g_stat[B_GLUE  ].eq, g_stat[B_GLUE  ].ne);

        LOGI("[cluster] glue  : calls=%u eq=%u ne=%u", g_stat[B_GLUE  ].calls, g_stat[B_GLUE  ].eq, g_stat[B_GLUE  ].ne);

        // 清空本窗口簇统计与采样标记
        g_stat[B_DECIDE]=Stat{}; g_stat[B_TABLE]=Stat{}; g_stat[B_TABLE2]=Stat{}; g_stat[B_GLUE]=Stat{}; g_stat[B_OTHER]=Stat{};
        {
            std::lock_guard<std::mutex> lk(g_sample_mu);
            g_sample_marks.erase(wid);
        }

        LOGI("[win=0] CLOSE (%s) dur=%" PRIu64 "ms", reason, (uint64_t)dur);
        dump_top_callers_and_clear();
    }
}
static bool window_opened(){ return g_window_open.load(); }
static void periodic_window_timeout(){
    while(true){
        std::this_thread::sleep_for(std::chrono::seconds(1));
        if (window_opened()){
            uint64_t dur = now_ms() - g_window_open_ts.load();
            if (dur > 20000) end_window_with_reason("timeout");
        }
    }
}

// ------------------- RESULT_PROBE （原异步打印保持） -------------------
struct ProbeBlob { uint64_t win_id; int off, len; std::array<uint8_t,128> data{}; };
static std::mutex g_pb_mtx;
static std::deque<ProbeBlob> g_pbq;
static std::atomic<bool> g_pb_thread_running{false};
static inline bool probe_off_ok(int off){ return off >= -0x1000 && off <= 0x1000; }
static inline int  clamp_probe_len(int len){ if (len<=0) return 0; if (len>128) return 128; return len; }
static void enqueue_probe_blob(const void* base, int off, int len, uint64_t win_id) {
    len = clamp_probe_len(len);
    if (len<=0 || !probe_off_ok(off) || !base) return;
    ProbeBlob pb{}; pb.win_id = win_id; pb.off = off; pb.len = len;
    memcpy(pb.data.data(), (const uint8_t*)base + off, (size_t)len);
    std::lock_guard<std::mutex> lk(g_pb_mtx);
    if (g_pbq.size() > 64) g_pbq.pop_front();
    g_pbq.push_back(std::move(pb));
}
static void probe_blob_printer_thread(){
    while (g_pb_thread_running.load()){
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        std::deque<ProbeBlob> local;
        {
            std::lock_guard<std::mutex> lk(g_pb_mtx);
            if (g_pbq.empty()) continue;
            local.swap(g_pbq);
        }
        for (const auto& pb : local){
            std::ostringstream key; key<<"probe|"<<pb.off<<"|"<<pb.len;
            if (!g_probe_gate.allow(key.str(), now_ms(), pb.win_id)) continue;
            std::ostringstream oss; oss<<std::hex<<std::uppercase;
            int show = clamp_probe_len(pb.len);
            for (int i=0;i<show;i++){
                if(i) oss<<' ';
                oss<<std::setw(2)<<std::setfill('0')<<(int)pb.data[i];
            }
            LOGI("[win=%llu] RESULT_PROBE off=%d len=%d HEX=%s (from copy)",
                 (unsigned long long)pb.win_id, pb.off, show, oss.str().c_str());
        }
    }
}
static void ensure_probe_printer_started(){
    static std::once_flag once;
    std::call_once(once, []{
        g_pb_thread_running.store(true);
        std::thread(probe_blob_printer_thread).detach();
    });
}

// ---- 安全读取守护，用于快照 ----
static thread_local sigjmp_buf g_read_jmp;
static void read_guard_handler(int, siginfo_t*, void*) { siglongjmp(g_read_jmp, 1); }
static bool safe_snapshot_and_dedupe_hard(const void* base, uint8_t tag, int ret_for_line, void* lr_for_line){
    if (!base) return true;
    struct sigaction old_segv{}, old_bus{}, sa{};
    sigemptyset(&sa.sa_mask); sa.sa_flags = SA_SIGINFO | SA_NODEFER; sa.sa_sigaction = read_guard_handler;
    sigaction(SIGSEGV, &sa, &old_segv); sigaction(SIGBUS,  &sa, &old_bus);
    bool ok = true;
    if (sigsetjmp(g_read_jmp, 1) == 0) {
        int headn = read_int_file("/data/local/tmp/zygisk_obs.hex_head", 32);
        headn = std::max(16, std::min(128, headn));
        uint8_t head[32]{};
        std::array<uint8_t,128> buf{};
        memcpy(buf.data(), base, (size_t)headn);
        memcpy(head, buf.data(), 32);

        std::ostringstream hex; hex<<std::hex<<std::uppercase;
        int show = std::min(64, headn);
        for(int i=0;i<show;i++){ if(i) hex<<' '; hex<<std::setw(2)<<std::setfill('0')<<(int)buf[i]; }

        char line[512];
        if (g_trace_so_on && lr_for_line){
            std::string so; void* sbase=nullptr; uintptr_t off=0;
            if (addr_to_so_off((uintptr_t)lr_for_line, so, &sbase, off)){
                snprintf(line, sizeof(line), "[probe] head=%d HEX=%s (base=%p) | ret=%d | caller=%s+0x%zx",
                         headn, hex.str().c_str(), base, ret_for_line, so.c_str(), (size_t)off);
            } else {
                snprintf(line, sizeof(line), "[probe] head=%d HEX=%s (base=%p) | ret=%d",
                         headn, hex.str().c_str(), base, ret_for_line);
            }
        } else {
            snprintf(line, sizeof(line), "[probe] head=%d HEX=%s (base=%p) | ret=%d",
                     headn, hex.str().c_str(), base, ret_for_line);
        }
        dedupe2_record_or_merge(head, (uintptr_t)base, tag, ret_for_line, (uintptr_t)lr_for_line, line);
    } else ok=false;
    sigaction(SIGSEGV, &old_segv, nullptr);
    sigaction(SIGBUS,  &old_bus,  nullptr);
    return ok;
}

static size_t install_cronet_got_cmp();
// ======= libc / crypto hook 装载 =======
static bool try_install_vcn_gateway(bool dryrun);


// [main_51_1] lightweight maps probe to avoid LibRange dependency before its definition
static bool maps_contains(const char* so){
    std::ifstream f("/proc/self/maps");
    if(!f.good()) return false;
    std::string line;
    while(std::getline(f, line)){
        if (line.find(so) != std::string::npos) return true;
    }
    return false;
}


static void run_install_cronet_got_cmp(){

if (sw_no_cronet_got()) {
    LOGI("[GOT] cronet installer disabled by no_cronet_got");
    return;
}


    bool allow = file_exists_("/data/local/tmp/zygisk_obs.allow_got");
    bool dry   = file_exists_("/data/local/tmp/zygisk_obs.allow_got.dryrun");
    LOGI("[install] enter (allow_got=%d dryrun=%d)", (int)allow,(int)dry);
    if (!allow){
        LOGI("[install] skip: allow_got not present");
        return;
    }

    // ==== A1. mapping readiness: 只要 cronet ====
    const bool cron_ok = refresh_cronet_ranges_with_retry(); // ensure base/text populated
    /* const bool vcn_ok = refresh_vcn_text_range_once(); */      // non-blocking

    if (!cron_ok) {
        LOGI("[install] mapping not ready (cronet=0) -> schedule retry");
        /* schedule_retry_in_ms(get_retry_delay_ms_early()); */  // A2：早期更密集
        return;
    }

    // 先做 GOT（关键：不要因为 vcn 未就绪而 return）
    size_t any = 0;
    // 尝试 Cronet 内 GOT/RELA 改写（memcmp-family）
    if (!dry) {
        any = install_cronet_got_cmp();
        g_got_slots.store((uint32_t)any, std::memory_order_release);
        g_last_got_ts.store(now_monotonic_ms(), std::memory_order_release);
    } else {
        // DRYRUN: 通过 install_cronet_got_cmp() 的探测日志观察
        any = install_cronet_got_cmp();
    }
    LOGI("[GOT] cronet any=%zu dry=%d", any, (int)dry);

    // vcn gateway 作为“加分项”，失败不阻塞
    size_t vgw = try_install_vcn_gateway(dry);
    LOGI("[vcn-gw] tried=%zu (non-blocking)", vgw);
    try_install_optional_global_shortcuts();


    // 如果这次 any=0，依然安排短期重试，直到命中或窗口结束
    if (any == 0) {
        /* schedule_retry_in_ms(get_retry_delay_ms_early()); */
    }

    LOGI("[install] leave (any=%zu)", any);
}
static int (*orig_v2_cb)(void*)   = nullptr;
using v2_post_t = int64_t(*)(int64_t a1, int64_t a2, int64_t* a3);
static v2_post_t orig_v2_post = nullptr;

// ====== LibRange 提前定义 ======
struct LibRange { uintptr_t start=0, end=0; };
static bool find_lib_range(const std::string& name, struct LibRange* out){
    std::ifstream f("/proc/self/maps");
    if(!f.good()) return false;
    std::string line; uintptr_t bestS=0,bestE=0;
    while(std::getline(f,line)){
        if(line.find(name)==std::string::npos) continue;
        uintptr_t s=0,e=0; sscanf(line.c_str(), "%lx-%lx", &s, &e);
        if(s && e && (!bestS || s<bestS)) bestS=s;
        if(s && e && e>bestE) bestE=e;
    }
    if(bestS && bestE){ out->start=bestS; out->end=bestE; return true; }
    return false;
}

// =======================================================
// [UPG-C] RESULT_PROBE 的“保底出现”工具：当 n==32 时（窗口内），
// 首次 key 才打印一条 ANY32/FINAL 样本（含 caller_off + bucket）
// =======================================================
static void maybe_print_any32_sample_first(uint64_t win_id, uint32_t caller_off, Bucket bkt,
                                           const uint8_t* a, const uint8_t* b, size_t n){
    if (!window_opened() || n!=32) return;
    load_final_offsets_once();
    bool is_final = is_final_off(caller_off) || is_stable_final_off(caller_off);

    std::lock_guard<std::mutex> lk(g_sample_mu);
    auto it = g_sample_marks.find(win_id);
    if (it==g_sample_marks.end()) return;
    SampleMark& mk = it->second;

    // dedupe：FINAL 优先，只打印一次；ANY32 也只打印一次
    if (is_final){
        if (mk.final32) return;
        mk.final32 = true;
    } else {
        if (mk.any32) return;
        mk.any32 = true;
    }

    // 打印 32B 两端 HEX（头 32B）
    char hexA[3*32+1]={0}, hexB[3*32+1]={0};
    size_t posA=0,posB=0;
    for (int i=0;i<32;i++){ posA+=snprintf(hexA+posA, sizeof(hexA)-posA, "%02X ", (int)a[i]&0xFF); }
    for (int i=0;i<32;i++){ posB+=snprintf(hexB+posB, sizeof(hexB)-posB, "%02X ", (int)b[i]&0xFF); }

    const char* tag = is_final ? "FINAL" : "ANY32";
    const char* bname = (bkt==B_DECIDE?"decide": bkt==B_TABLE?"table": bkt==B_TABLE2?"table2": bkt==B_GLUE?"glue":"other");
    LOGI("[sample:%s] win=%llu caller=+0x%x bucket=%s A32=%s | B32=%s",
         tag, (unsigned long long)win_id, caller_off, bname, hexA, hexB);
}

// =======================================================
// [UPG-D] 短路(bypass)的“安全版”判定
// 仅当：窗口期 && bucket in {Cluster1,2(可拓展3)} && len==32 && 打开 bypass 文件
// =======================================================
static inline bool should_force_eq(uint32_t /*caller_off*/, Bucket /*bkt*/, size_t /*n*/) {
    return false;
}

static bool looks_ascii_payload(const void* ptr, size_t n);
static bool should_force_eq_prehandshake(uint32_t /*caller_off*/,
                                         size_t /*n*/,
                                         const void* /*a*/,
                                         const void* /*b*/,
                                         int /*orig_ret*/) {
    return false;
}

static bool should_force_cert_cmp(uint32_t /*caller_off*/,
                                  size_t /*n*/,
                                  int /*orig_ret*/) {
    return false;
}

// ------------------- libc inline hook（升级 E） -------------------
using DobbyHook_t = int(*)(void*, void*, void**);
static DobbyHook_t pDobbyHook = nullptr;

static inline bool dobby_ready(){ return pDobbyHook!=nullptr; }
static inline int  DobbyHookP(void* f, void* r, void** o){
    if (!pDobbyHook) return -1;
    return pDobbyHook(f,r,o);
}
using android_dlopen_ext_t = void* (*)(const char*, int, const android_dlextinfo*);
static android_dlopen_ext_t p_android_dlopen_ext = nullptr;

static int ensure_android_dlopen_resolved(){
    if (p_android_dlopen_ext) return 0;
    p_android_dlopen_ext = (android_dlopen_ext_t)dlsym(RTLD_DEFAULT,"android_dlopen_ext");
    return p_android_dlopen_ext? 0 : -1;
}
static void* dlopen_from_module_fd(const char* soname){
    if (ensure_android_dlopen_resolved()!=0) { LOGW("[loader] android_dlopen_ext symbol not found"); return nullptr; }
    int dirfd = g_module_dir_fd.load(); if (dirfd<0) { LOGW("[loader] invalid module_dir_fd"); return nullptr; }
    int fd = openat(dirfd, soname, O_RDONLY|O_CLOEXEC);
    if (fd<0){ LOGW("[loader] openat %s failed: %s", soname, strerror(errno)); return nullptr; }
    android_dlextinfo ext{}; ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD | ANDROID_DLEXT_FORCE_LOAD; ext.library_fd=fd;
    void* h = p_android_dlopen_ext(soname, RTLD_NOW|RTLD_LOCAL, &ext);
    if (!h){ const char* e = dlerror(); LOGW("[loader] android_dlopen_ext(%s) failed: %s", soname, e?e:"(null)"); }
    close(fd);
    if (h) LOGI("[loader] loaded via module-fd(FORCE_LOAD): %s -> %p", soname, h);
    return h;
}
static void* dlopen_via_procfd(const char* soname){
    int dirfd = g_module_dir_fd.load(); if (dirfd<0) return nullptr;
    int fd = openat(dirfd, soname, O_RDONLY|O_CLOEXEC);
    if (fd<0){ LOGW("[loader] procfd openat %s failed: %s", soname, strerror(errno)); return nullptr; }
    char path[64]; snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    void* h = dlopen(path, RTLD_NOW|RTLD_LOCAL);
    if (!h){ const char* e = dlerror(); LOGW("[loader] dlopen(%s) via procfd failed: %s", path, e?e:"(null)"); }
    else LOGI("[loader] loaded via /proc/self/fd: %s -> %p", path, h);
    close(fd); return h;
}
static int memfd_create_compat(const char* name, unsigned int flags){
#ifdef SYS_memfd_create
    return (int)syscall(SYS_memfd_create, name, flags);
#else
    errno = ENOSYS; return -1;
#endif
}
static void* dlopen_via_memfd_copy(const char* soname){
    int dirfd = g_module_dir_fd.load(); if (dirfd<0) return nullptr;
    int src = openat(dirfd, soname, O_RDONLY|O_CLOEXEC);
    if (src<0){ LOGW("[loader] memfd openat %s failed: %s", soname, strerror(errno)); return nullptr; }
    struct stat st{}; if (fstat(src, &st)!=0 || st.st_size<=0){ LOGW("[loader] memfd fstat fail: %s", strerror(errno)); close(src); return nullptr; }
    int mfd = memfd_create_compat("dobby", MFD_CLOEXEC);
    if (mfd<0){ LOGW("[loader] memfd_create fail: %s", strerror(errno)); close(src); return nullptr; }
    ssize_t left = st.st_size; char buf[4096];
    while(left>0){ ssize_t r = read(src, buf, sizeof(buf)); if (r<=0){ LOGW("[loader] memfd read fail: %s", strerror(errno)); break; } ssize_t w=write(mfd, buf, r); if(w!=r){ LOGW("[loader] memfd write fail: %s", strerror(errno)); break; } left -= r; }
    close(src); if (left>0){ close(mfd); return nullptr; }
    if (ensure_android_dlopen_resolved()!=0){ close(mfd); return nullptr; }
    android_dlextinfo ext{}; ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD | ANDROID_DLEXT_FORCE_LOAD; ext.library_fd=mfd;
    void* h = p_android_dlopen_ext("memfd:dobby", RTLD_NOW|RTLD_LOCAL, &ext);
    if (!h){ const char* e = dlerror(); LOGW("[loader] android_dlopen_ext(memfd) failed: %s", e?e:"(null)"); }
    close(mfd);
    if (h) LOGI("[loader] loaded via memfd(FORCE_LOAD): %p", h);
    return h;
}
static bool load_dobby_once(){
    static std::atomic<bool> tried{false};
    if (tried.load() && pDobbyHook) return true;
    if (tried.load() && !pDobbyHook) return false;
    tried.store(true);
    void* h = dlopen_from_module_fd("libdobby.so");
    if (!h) h = dlopen_from_module_fd("lib/arm64/libdobby.so");
    if (!h){ LOGW("[dobby] fallback: /proc/self/fd"); h = dlopen_via_procfd("libdobby.so"); if (!h) h = dlopen_via_procfd("lib/arm64/libdobby.so"); }
    if (!h && path_exists("/data/local/tmp/zygisk_obs.memfd")){ LOGW("[dobby] fallback: memfd"); h = dlopen_via_memfd_copy("libdobby.so"); if (!h) h = dlopen_via_memfd_copy("lib/arm64/libdobby.so"); }
    if (!h && path_exists("/data/local/tmp/zygisk_obs.dobby_path")){ std::string p = read_str_file("/data/local/tmp/zygisk_obs.dobby_path"); if (!p.empty()){ LOGW("[dobby] fallback: dobby_path -> %s", p.c_str()); h = dlopen(p.c_str(), RTLD_NOW|RTLD_LOCAL); if (!h){ const char* e = dlerror(); LOGW("[dobby] dlopen(%s) failed: %s", p.c_str(), e?e:"(null)"); } } }
    if (!h){ LOGW("[dobby] load failed (all fallbacks exhausted)"); return false; }
    pDobbyHook = (DobbyHook_t)dlsym(h,"DobbyHook");
    if (!pDobbyHook){ const char* e = dlerror(); LOGW("[dobby] DobbyHook resolve failed: %s", e?e:"(null)"); return false; }
    LOGI("[dobby] ready @ %p", (void*)pDobbyHook);
    return true;
}

// ------------------- dlopen 跟随（保持原能力） -------------------
static void install_crypto_hooks_if_needed(); // fwd
static void* g_orig_android_dlopen_ext = nullptr;
static void* g_orig_dlopen = nullptr;

static int hook_sym_if(void* sym, void* repl, void** origp){
    if (!sym) return -1;
    if (!dobby_ready() && !load_dobby_once()) return -1;
    int r = DobbyHookP(sym, repl, origp);
    if (r!=0){ std::this_thread::sleep_for(std::chrono::milliseconds(100)); r = DobbyHookP(sym, repl, origp); }
    return r;

}
// ==== loader-follow: added triggers ====
static inline bool dlopen_trigger_enabled() {
    return access("/data/local/tmp/zygisk_obs.no_dlopen_trigger", F_OK) != 0;
}

static inline void on_library_loaded_sscronet() {
    refresh_cronet_ranges_with_retry();
    if (dlopen_trigger_enabled()) {
        run_install_cronet_got_cmp();
    }
}

static inline void on_library_loaded_vcn() {
// 屏蔽 vcn-gate 的运行时开关：/data/local/tmp/zygisk_obs.no_vcn_gate
    if (access("/data/local/tmp/zygisk_obs.no_vcn_gate", F_OK) == 0) {
        LOGI("[dlopen] vcn loaded -> gateway disabled by switch");
        return;
    }
    bool dry = (access("/data/local/tmp/zygisk_obs.allow_got.dryrun", F_OK) == 0);
    (void)try_install_vcn_gateway(dry);
}

// =======================================

extern "C" void* my_android_dlopen_ext_wrapper(const char* filename, int flag, const android_dlextinfo* extinfo){

    using Fn = void* (*)(const char*, int, const android_dlextinfo*);
    Fn orig = (Fn)g_orig_android_dlopen_ext;
    void* h = orig ? orig(filename, flag, extinfo) : nullptr;
    if (h && filename){
        if (strstr(filename, "libttcrypto.so")) install_crypto_hooks_if_needed();
        if (strstr(filename, "libsscronet.so")) on_library_loaded_sscronet();
        if (strstr(filename, "libvcnverify.so")) on_library_loaded_vcn();
    }
    return h;

}
extern "C" void* my_dlopen_wrapper(const char* filename, int flag){

    using Fn = void* (*)(const char*, int);
    Fn orig = (Fn)g_orig_dlopen;
    void* h = orig ? orig(filename, flag) : nullptr;
    if (h && filename){
        if (strstr(filename, "libttcrypto.so")) install_crypto_hooks_if_needed();
        if (strstr(filename, "libsscronet.so")) on_library_loaded_sscronet();
        if (strstr(filename, "libvcnverify.so")) on_library_loaded_vcn();
    }
    return h;

}
static void install_loader_follow_hooks(){

    if (!dobby_ready() && !load_dobby_once()){ LOGW("[loader] skip loader hooks (Dobby not ready)"); return; }
    void* s1 = dlsym(RTLD_DEFAULT, "android_dlopen_ext");
    if (hook_sym_if(s1, (void*)my_android_dlopen_ext_wrapper, (void**)&g_orig_android_dlopen_ext) == 0)
        LOGI("[loader] hooked android_dlopen_ext");
    void* s2 = dlsym(RTLD_DEFAULT, "dlopen");
    if (hook_sym_if(s2, (void*)my_dlopen_wrapper, (void**)&g_orig_dlopen) == 0)
        LOGI("[loader] hooked dlopen");

}

// ------------------- crypto 钩（仅 libttcrypto.so 内） -------------------
static int DobbyHookP_wrap(void* f, void* r, void** o){
    if (!dobby_ready() && !load_dobby_once()) return -1;
    return DobbyHookP(f,r,o);
}
static void install_v2_inline_hooks();

static void install_crypto_hooks_if_needed(){
    static std::atomic<bool> installed{false};
    if (installed.exchange(true)) return;

    resolve_libc_compares(); // 仅解析 libc 符号

    auto hook_in = [&](const char* lib, const char* sym, void* repl, void** origp){
        void* h = dlopen(lib, RTLD_NOW|RTLD_NOLOAD);
        if (!h) h = dlopen(lib, RTLD_NOW);
        if (!h){ LOGW("[crypto] dlopen %s failed: %s", lib, dlerror()); return; }
        void* s = dlsym(h, sym);
        if (!s){ LOGW("[crypto] %s not found in %s", sym, lib); return; }
        if (dobby_ready() || load_dobby_once()){
            int r = DobbyHookP(s, repl, origp);
            LOGI("[crypto] hook %s in %s -> %s", sym, lib, r==0?"OK":"FAIL");
        } else {
            LOGW("[crypto] Dobby not ready; skip inline hook for %s", sym);
        }
    };

    hook_in("libttcrypto.so","CRYPTO_memcmp",   (void*)CRYPTO_memcmp_veneer,          (void**)&orig_crypto_CRYPTO_memcmp);
    hook_in("libttcrypto.so","OPENSSL_memcmp",  (void*)OPENSSL_memcmp_veneer,         (void**)&orig_crypto_OPENSSL_memcmp);
    hook_in("libttcrypto.so","timingsafe_bcmp", (void*)timingsafe_bcmp_veneer, (void**)&orig_crypto_timingsafe_bcmp);

    LOGI("[crypto] installed (inline in libttcrypto.so only)");
}

// =======================================================
// [UPG-E] libc_memcmp_inline：若存在开关文件则强启内联替身；
//         打“确认打印”（符号地址/patch起始/是否 BTI/MTE 等）
//         同时对 bcmp/timingsafe_bcmp/__memcmp_chk 做兜底
// =======================================================
static void install_libc_memcmp_inline(){
    bool enable = (0 == access("/data/local/tmp/zygisk_obs.libc_memcmp_inline", F_OK))
               || (0 == access("/data/local/tmp/zygisk_obs.force_inline_libc", F_OK));
    if (!enable) {
        LOGW("[libc] memcmp inline disabled (no switch file)");
        return;
    }
    resolve_libc_compares();
    if (!orig_libc_memcmp){ LOGW("[libc] orig_libc_memcmp not found; skip inline"); return; }
    if (!dobby_ready() && !load_dobby_once()){ LOGW("[libc] Dobby not ready; skip memcmp inline"); return; }

#if defined(__aarch64__)
    bool bti_supported = true;
#else
    bool bti_supported = false;
#endif
    // 尝试打补丁
    int r1 = DobbyHookP((void*)orig_libc_memcmp, (void*)memcmp_veneer, (void**)&orig_libc_memcmp);
    LOGI("[libc] inline hook memcmp -> %s | sym=%p | BTI=%d MTE=?",
         r1==0?"OK":"FAIL", (void*)orig_libc_memcmp, bti_supported?1:0);

    if (orig_libc___memcmp_chk){
        int r = DobbyHookP((void*)orig_libc___memcmp_chk, (void*)memcmp_veneer, (void**)&orig_libc___memcmp_chk);
        LOGI("[libc] inline hook __memcmp_chk -> %s | sym=%p", r==0?"OK":"FAIL", (void*)orig_libc___memcmp_chk);
    } else {
        LOGI("[libc] __memcmp_chk not found");
    }
    if (orig_libc_bcmp){
        int r = DobbyHookP((void*)orig_libc_bcmp, (void*)memcmp_veneer, (void**)&orig_libc_bcmp);
        LOGI("[libc] inline hook bcmp -> %s | sym=%p", r==0?"OK":"FAIL", (void*)orig_libc_bcmp);
    } else {
        LOGI("[libc] bcmp not found");
    }
    if (orig_libc_timingsafe_bcmp){
        int r = DobbyHookP((void*)orig_libc_timingsafe_bcmp, (void*)memcmp_veneer, (void**)&orig_libc_timingsafe_bcmp);
        LOGI("[libc] inline hook timingsafe_bcmp -> %s | sym=%p", r==0?"OK":"FAIL", (void*)orig_libc_timingsafe_bcmp);
    } else {
        LOGI("[libc] timingsafe_bcmp not found");
    }
}

// =======================================================
// memcmp 调度（核心观测与短路注入点）
// =======================================================
static bool looks_ascii32(const uint8_t* p){
    int printable=0, nul=0; for (int i=0;i<32;i++){ if (p[i]==0){ nul++; continue; } if (p[i]>=0x20 && p[i]<=0x7E) printable++; }
    return (nul==0) && (printable>=22);
}

using final_cmp_fn_t = int(*)(const void*, const void*, size_t);

struct FinalHookCtx {
    uint32_t off;
    const char* name;
    final_cmp_fn_t hook;
    bool allow_windowless_default;
    std::atomic<bool> installed;
    std::atomic<bool> force_always;
    std::atomic<final_cmp_fn_t> orig;

    FinalHookCtx(uint32_t o,
                 const char* n,
                 final_cmp_fn_t h,
                 bool allow_windowless)
        : off(o),
          name(n),
          hook(h),
          allow_windowless_default(allow_windowless),
          installed(false),
          force_always(false),
          orig(nullptr) {}
};

static int final_cmp_hook_common(FinalHookCtx* ctx, const void* a, const void* b, size_t n);
static int final_cmp_hook_1fc160(const void* a, const void* b, size_t n);
static int final_cmp_hook_1fc110(const void* a, const void* b, size_t n);
static int final_cmp_hook_2e7930(const void* a, const void* b, size_t n);
static int final_cmp_hook_32ed20(const void* a, const void* b, size_t n);
static int final_cmp_hook_32ed54(const void* a, const void* b, size_t n);
static int final_cmp_hook_345a74(const void* a, const void* b, size_t n);

static FinalHookCtx g_final_hook_1fc160{0x1FC160, "1FC160", final_cmp_hook_1fc160, false};
static FinalHookCtx g_final_hook_1fc110{0x1FC110, "1FC110", final_cmp_hook_1fc110, false};
static FinalHookCtx g_final_hook_2e7930{0x2E7930, "2E7930", final_cmp_hook_2e7930, false};
static FinalHookCtx g_final_hook_32ed20{0x32ED20, "32ED20", final_cmp_hook_32ed20, false};
static FinalHookCtx g_final_hook_32ed54{0x32ED54, "32ED54", final_cmp_hook_32ed54, false};
static FinalHookCtx g_final_hook_345a74{0x345A74, "345A74", final_cmp_hook_345a74, false};

static FinalHookCtx* lookup_final_hook_ctx(uint32_t off) {
    switch (off) {
        case 0x1FC160: return &g_final_hook_1fc160;
        case 0x1FC110: return &g_final_hook_1fc110;
        case 0x2E7930: return &g_final_hook_2e7930;
        case 0x32ED20: return &g_final_hook_32ed20;
        case 0x32ED54: return &g_final_hook_32ed54;
        case 0x345A74: return &g_final_hook_345a74;
        default: return nullptr;
    }
}

static inline final_cmp_fn_t ensure_final_orig(FinalHookCtx* ctx) {
    final_cmp_fn_t orig = ctx->orig.load(std::memory_order_acquire);
    if (!orig) {
        LOGW("[final] %s orig missing; fallback to libc memcmp", ctx->name);
        return reinterpret_cast<final_cmp_fn_t>(&memcmp);
    }
    return orig;
}

static bool looks_ascii_payload(const void* ptr, size_t n) {
    if (!ptr || n == 0) return false;
    if (n < 16) return false;
    uint8_t head[32]={0};
    size_t copy = std::min(static_cast<size_t>(32), n);
    memcpy(head, ptr, copy);
    return looks_ascii32(head);
}

static int final_cmp_hook_common(FinalHookCtx* ctx, const void* a, const void* b, size_t n) {
    final_cmp_fn_t orig = ensure_final_orig(ctx);
    int orig_ret = orig ? orig(a, b, n) : memcmp(a, b, n);
    if (sw_memcmp_passthru()) return orig_ret;

    if (!(n==24 || n==32 || n==64 || n==80)) {
        return orig_ret;
    }

    bool ascii_a = looks_ascii_payload(a, n);
    bool ascii_b = looks_ascii_payload(b, n);
    const bool host_cmp = is_host_compare_offset(ctx->off);
    if ((ascii_a || ascii_b) && !host_cmp) {
        return orig_ret;
    }

    if (is_ascii_config_offset(ctx->off)) {
        return orig_ret;
    }

    const bool force = ctx->force_always.load(std::memory_order_acquire) ||
                       ctx->allow_windowless_default;
    const bool bypass = bypass_on();
    const bool domain_ok = ignore_domain_on() || domain_whitelisted();

    if (ctx->off == 0x1FC160 && skip_1fc160_on()) {
        return orig_ret;
    }

    if (host_cmp) {
        if (!bypass || !domain_ok) return orig_ret;

        bool allow_force = (orig_ret != 0);
        if (force_hostcmp_override_on()) {
            allow_force = true;
        }
        if (allow_force) {
            if (!window_opened()) {
                void* caller = __builtin_return_address(0);
                window_open_tag_ctx("hostcmp", caller, ctx->off);
            }
            LOGI("[hostcmp] force EQ @ +0x%x len=%zu orig=%d", ctx->off, n, orig_ret);
            return 0;
        }
        return orig_ret;
    }

    if (force) {
        if (!bypass || !domain_ok) return orig_ret;
    } else {
        if (!window_opened()) return orig_ret;
        if (!bypass || !domain_ok) return orig_ret;
        Bucket bkt = classify(ctx->off);
        if (!should_force_eq(ctx->off, bkt, n)) return orig_ret;
    }

    LOGV("[final] force EQ @ +0x%x (%s) len=%zu orig=%d (force=%d bypass=%d)", ctx->off, ctx->name, n, orig_ret, force ? 1 : 0, bypass ? 1 : 0);
    return 0;
}

static int final_cmp_hook_1fc160(const void* a, const void* b, size_t n) {
    return final_cmp_hook_common(&g_final_hook_1fc160, a, b, n);
}
static int final_cmp_hook_1fc110(const void* a, const void* b, size_t n) {
    return final_cmp_hook_common(&g_final_hook_1fc110, a, b, n);
}
static int final_cmp_hook_2e7930(const void* a, const void* b, size_t n) {
    return final_cmp_hook_common(&g_final_hook_2e7930, a, b, n);
}
static int final_cmp_hook_32ed20(const void* a, const void* b, size_t n) {
    return final_cmp_hook_common(&g_final_hook_32ed20, a, b, n);
}
static int final_cmp_hook_32ed54(const void* a, const void* b, size_t n) {
    return final_cmp_hook_common(&g_final_hook_32ed54, a, b, n);
}
static int final_cmp_hook_345a74(const void* a, const void* b, size_t n) {
    return final_cmp_hook_common(&g_final_hook_345a74, a, b, n);
}

static int memcmp_dispatch_compare(const char* which, int (*orig)(const void*,const void*,size_t),
                                   const void* a, const void* b, size_t n, int orig_ret)
{
    // 仅关注 32/64/80
    if (!(n==24 || n==32 || n==64 || n==80)) return orig_ret;

    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    if (!in_cronet_text(pc)) return orig_ret;

    // 轻量去噪
    uint8_t head[32]={0};
    size_t hn = std::min((size_t)32, n);
    if (a && hn>0) memcpy(head, a, hn);

    // 计算 caller_off，相对 cronet base/text
    uint32_t off = caller_off_rel_cronet(pc);
    Bucket bkt = classify(off);

    // ===== [UPG-C] 只要 n==32，窗口内保底打一条样本（首见）
    if (n==32 && a && b) {
        maybe_print_any32_sample_first(t_current_window? t_current_window : g_window_id.load(), off, bkt,
                                       (const uint8_t*)a, (const uint8_t*)b, n);
    }

    // ===== 在任何提前返回前，先处理所有强制改写逻辑 =====
    bool did_force = false;
    int ret = orig_ret;
    if (!sw_memcmp_passthru() && bypass_on()) {
        bool host_offset = is_host_compare_offset(off);
        bool cert_offset = !host_offset && is_ssl_pin_offset(off);
        bool special_260f90 = (off == 0x260F90u);
        bool ascii_a = looks_ascii_payload(a, n);
        bool ascii_b = looks_ascii_payload(b, n);
        bool ascii_mix = ascii_a || ascii_b;

        if (is_ascii_config_offset(off)) {
            cert_offset = false;
        }

        if (special_260f90) {
            bool len_ok = (n == 24 || n == 32 || n == 64 || n == 80);
            bool domain_ok = ignore_domain_on() || domain_whitelisted();
            bool override_force = force_certcmp_override_on();
            if (len_ok && ret != 0 && (domain_ok || override_force)) {
                if (!window_opened()) {
                    window_open_tag_ctx("certcmp260", (void*)pc, off);
                }
                if (!g_window_tampered.exchange(true)) g_tampered_off.store(off);
                LOGI("[certcmp-260] force EQ @ +0x%x len=%zu orig=%d ascii=%d domain_ok=%d override=%d",
                     off, n, orig_ret, ascii_mix ? 1 : 0, domain_ok ? 1 : 0, override_force ? 1 : 0);
                ret = 0;
                did_force = true;
            }
        } else if (host_offset) {
            bool domain_ok = ignore_domain_on() || domain_whitelisted();
            if (domain_ok && ascii_mix && ret != 0) {
                if (!window_opened()) {
                    window_open_tag_ctx("hostcmp", (void*)pc, off);
                }
                if (!g_window_tampered.exchange(true)) g_tampered_off.store(off);
                LOGI("[hostcmp] force EQ @ +0x%x len=%zu orig=%d", off, n, orig_ret);
                ret = 0;
                did_force = true;
            }
        } else if (cert_offset) {
            bool len_ok = (n == 32 || n == 64 || n == 80);
            if (len_ok && !ascii_mix && ret != 0) {
                if (!window_opened()) {
                    window_open_tag_ctx("certcmp", (void*)pc, off);
                }
                if (!g_window_tampered.exchange(true)) g_tampered_off.store(off);
                LOGI("[certcmp] force EQ @ +0x%x len=%zu orig=%d", off, n, orig_ret);
                ret = 0;
                did_force = true;
            }
        }
    }

    // ===== [UPG-A] 去重+计数（首见打印）
    {
        uint64_t sig = fnv1a64(a, std::min((size_t)32,n)); // head32_sig
        AggKey k{ (uint32_t)(t_current_window? t_current_window : g_window_id.load()),
                  off, sig, (uint16_t)n };
        bool first=false;
        {
            std::lock_guard<std::mutex> lk(g_agg_mu);
            auto it = g_agg.find(k);
            if (it == g_agg.end()){
                first = true;
                g_agg.emplace(k, Agg{1, orig_ret});
            } else {
                it->second.hits++;
                it->second.last_r = orig_ret;
            }
        }
        if (first){
            // 首次即时打印（不刷屏）
            LOGI("[first] win=%u caller=+0x%x len=%u head32=%016llx r=%d",
                 k.win_id, k.caller_off, k.len, (unsigned long long)k.head32_sig, orig_ret);
        }
    }

    // ===== 原本“近期相同AB”去重统计，顺带更新 caller 累计
    if (n==32){
        uint8_t A[32]={0}; memcpy(A, a, 32);
        if (!did_force && looks_ascii32(A)) {
            acc_stat(pc, ret);
            goto BYPASS_AND_RET;
        }
        if (!did_force && g_recent_ab.seen_or_add(make_recent_key(A,b,32), now_ms())) {
            acc_stat(pc, ret);
            if (g_trace_ret_on) LOGI("[probe-ret] r=%d (%s)", ret, (ret==0?"PASS":"FAIL"));
            goto BYPASS_AND_RET;
        }
    }

    // ===== 组装首条（进入硬去重通道）
    {
        int headn = read_int_file("/data/local/tmp/zygisk_obs.hex_head", 32);
        headn = std::max(16, std::min(128, headn));
        int show = std::min(headn, (int)std::min((size_t)64, n));
        std::ostringstream hex; hex<<std::hex<<std::uppercase;
        for(int i=0;i<show && i<(int)n;i++){ if(i) hex<<' '; hex<<std::setw(2)<<std::setfill('0')<<((int)((const uint8_t*)a)[i] & 0xFF); }
        char line[512];
        if (g_trace_so_on){
            std::string so; void* sbase=nullptr; uintptr_t offpc=0;
            if (addr_to_so_off(pc, so, &sbase, offpc)){
                snprintf(line, sizeof(line), "[probe:%s] head=%d HEX=%s (base=%p) | caller=%s+0x%zx",
                         which, headn, hex.str().c_str(), b, so.c_str(), (size_t)offpc);
            } else {
                snprintf(line, sizeof(line), "[probe:%s] head=%d HEX=%s (base=%p)", which, headn, hex.str().c_str(), b);
            }
        } else {
            snprintf(line, sizeof(line), "[probe:%s] head=%d HEX=%s (base=%p)", which, headn, hex.str().c_str(), b);
        }
        dedupe2_record_or_merge(head, (uintptr_t)b, /*tag=*/1, /*ret_for_line=*/orig_ret, pc, line);
    }

BYPASS_AND_RET:
    // ===== [UPG-B] 簇计数
    g_stat[bkt].calls++;
    if (ret==0) g_stat[bkt].eq++; else g_stat[bkt].ne++;

    // ===== 统一 [probe-ret] 进入硬去重（tag=2）
    {
        char line[256];
        if (g_trace_so_on){
            std::string so; void* sbase=nullptr; uintptr_t offpc=0;
            if (addr_to_so_off(pc, so, &sbase, offpc)){
                snprintf(line, sizeof(line), "[probe-ret:%s] r=%d (%s) n=%zu | caller=%s+0x%zx",
                         which, ret, (ret==0?"EQ":(ret<0?"LT":"GT")), n, so.c_str(), (size_t)offpc);
            } else {
                snprintf(line, sizeof(line), "[probe-ret:%s] r=%d (%s) n=%zu | caller=?",
                         which, ret, (ret==0?"EQ":(ret<0?"LT":"GT")), n);
            }
        } else {
            snprintf(line, sizeof(line), "[probe-ret:%s] r=%d (%s) n=%zu",
                     which, ret, (ret==0?"EQ":(ret<0?"LT":"GT")), n);
        }
        dedupe2_record_or_merge(head, (uintptr_t)b, /*tag=*/2, /*ret_for_line=*/ret, pc, line);
    }

    acc_stat(pc, ret);
    return ret;
}

// ------------------- libc/crypto veneer 实现 -------------------
extern "C" int my_memcmp_impl(const void* s1, const void* s2, size_t n){
    int r = orig_libc_memcmp? orig_libc_memcmp(s1,s2,n) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("memcmp", orig_libc_memcmp?orig_libc_memcmp:memcmp, s1,s2,n,r);
}
extern "C" int my___memcmp_chk_impl(const void* s1, const void* s2, size_t n, size_t bound){
    int r = orig_libc___memcmp_chk? orig_libc___memcmp_chk(s1,s2,n,bound) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("__memcmp_chk", (int(*)(const void*,const void*,size_t))orig_libc___memcmp_chk, s1,s2,n,r);
}
extern "C" int my_bcmp_impl(const void* s1, const void* s2, size_t n){
    int r = orig_libc_bcmp? orig_libc_bcmp(s1,s2,n) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("bcmp", (int(*)(const void*,const void*,size_t))orig_libc_bcmp, s1,s2,n,r);
}
extern "C" int my_timingsafe_bcmp_impl(const void* s1, const void* s2, size_t n){
    int r = orig_libc_timingsafe_bcmp? orig_libc_timingsafe_bcmp(s1,s2,n) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("timingsafe_bcmp", (int(*)(const void*,const void*,size_t))orig_libc_timingsafe_bcmp, s1,s2,n,r);
}
extern "C" int my_CRYPTO_memcmp_impl(const void* s1, const void* s2, size_t n){
    int r = orig_crypto_CRYPTO_memcmp? orig_crypto_CRYPTO_memcmp(s1,s2,n) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("CRYPTO_memcmp", orig_crypto_CRYPTO_memcmp?orig_crypto_CRYPTO_memcmp:memcmp, s1,s2,n,r);
}
extern "C" int my_OPENSSL_memcmp_impl(const void* s1, const void* s2, size_t n){
    int r = orig_crypto_OPENSSL_memcmp? orig_crypto_OPENSSL_memcmp(s1,s2,n) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("OPENSSL_memcmp", orig_crypto_OPENSSL_memcmp?orig_crypto_OPENSSL_memcmp:memcmp, s1,s2,n,r);
}
extern "C" int my_crypto_timingsafe_bcmp_impl(const void* s1, const void* s2, size_t n){
    int r = orig_crypto_timingsafe_bcmp? orig_crypto_timingsafe_bcmp(s1,s2,n) : memcmp(s1,s2,n);
    return memcmp_dispatch_compare("timingsafe_bcmp(crypto)", orig_crypto_timingsafe_bcmp?orig_crypto_timingsafe_bcmp:memcmp, s1,s2,n,r);
}

#if defined(__aarch64__)
extern "C" __attribute__((naked)) int my_memcmp(const void* s1, const void* s2, size_t n){ asm volatile("bti jc\n b my_memcmp_impl"); }
extern "C" __attribute__((naked)) int my___memcmp_chk(const void* s1, const void* s2, size_t n, size_t bound){ asm volatile("bti jc\n b my___memcmp_chk_impl"); }
extern "C" __attribute__((naked)) int my_bcmp(const void* s1, const void* s2, size_t n){ asm volatile("bti jc\n b my_bcmp_impl"); }
extern "C" __attribute__((naked)) int my_timingsafe_bcmp(const void* s1, const void* s2, size_t n){ asm volatile("bti jc\n b my_timingsafe_bcmp_impl"); }
extern "C" __attribute__((naked)) int my_CRYPTO_memcmp(const void* s1, const void* s2, size_t n){ asm volatile("bti jc\n b my_CRYPTO_memcmp_impl"); }
extern "C" __attribute__((naked)) int my_OPENSSL_memcmp(const void* s1, const void* s2, size_t n){ asm volatile("bti jc\n b my_OPENSSL_memcmp_impl"); }

#if 0 // disabled duplicate my_timingsafe_bcmp
extern "C" __attribute__((naked)) int my_timingsafe_bcmp(const void* s1, const void* s2, size_t n){ asm volatile("bti jc\n b my_crypto_timingsafe_bcmp_impl"); }
#endif

#else
extern "C" int my_memcmp(const void* s1, const void* s2, size_t n){
    if (sw_memcmp_passthru()) { return orig_libc_memcmp ? orig_libc_memcmp(s1, s2, n) : 0; }
 return my_memcmp_impl(s1,s2,n); }
extern "C" int my___memcmp_chk(const void* s1, const void* s2, size_t n, size_t bound){ return my___memcmp_chk_impl(s1,s2,n,bound); }
extern "C" int my_bcmp(const void* s1, const void* s2, size_t n){ return my_bcmp_impl(s1,s2,n); }
extern "C" int my_timingsafe_bcmp(const void* s1, const void* s2, size_t n){ return my_timingsafe_bcmp_impl(s1,s2,n); }
extern "C" int my_CRYPTO_memcmp(const void* s1, const void* s2, size_t n){
    if (sw_memcmp_passthru()) { return orig_crypto_CRYPTO_memcmp ? orig_crypto_CRYPTO_memcmp(s1, s2, n) : 0; }
 return my_CRYPTO_memcmp_impl(s1,s2,n); }
extern "C" int my_OPENSSL_memcmp(const void* s1, const void* s2, size_t n){
    if (sw_memcmp_passthru()) { return orig_crypto_OPENSSL_memcmp ? orig_crypto_OPENSSL_memcmp(s1, s2, n) : 0; }
 return my_OPENSSL_memcmp_impl(s1,s2,n); }
extern "C" int my_timingsafe_bcmp(const void* s1, const void* s2, size_t n){
    if (sw_memcmp_passthru()) { return orig_libc_timingsafe_bcmp ? orig_libc_timingsafe_bcmp(s1, s2, n) : 0; }
 return my_crypto_timingsafe_bcmp_impl(s1,s2,n); }
#endif

// ------------------- v2 inline hooks（Dobby） -------------------

// === [main_19.cpp UPGRADE-1/2] decide-layer short-circuit hooks (len gate relaxed) ===
// 目标：对 +0x2E7930（sub_2E7930）与 +0x1FC160（sub_1FC124）的“封装/桥接位”做整函数短路
// 只在：v2_post 窗口 + 目标域名 + 已开启 bypass 时生效；返回“相等/通过”（0）
// 同时放宽长度门槛：n ∈ {24,32,64,80} 或 32≤n≤80（与已有 should_force_eq 保持一致）

static int (*orig_sub_2E7930)(const void*, const void*, size_t) = nullptr; // memcmp 包装比较
static int (*orig_sub_1FC124)(const void*, const void*, size_t) = nullptr; // 上游 decide 桥接

static inline bool len_gate_ok(size_t n){
    if (n==24 || n==32 || n==64 || n==80) return true;
    if (n>=32 && n<=80) return true;
    return false;
}

static inline bool sc_guard(){
    return window_opened() && bypass_on() && domain_whitelisted();
}

extern "C" int hook_sub_2E7930(const void* a, const void* b, size_t n){
    if (sc_guard() && len_gate_ok(n)) {
        uint64_t wid = (t_current_window? t_current_window : g_window_id.load());
        uintptr_t pc = (uintptr_t)__builtin_return_address(0);
        uint32_t off = caller_off_rel_cronet(pc);
        LOGI("[short] sub_2E7930: force PASS | win=%llu len=%zu caller=+0x%x",
             (unsigned long long)wid, n, off);
        if (!g_window_tampered.exchange(true)) g_tampered_off.store(off);
        return 0; // 直接“相等/通过”
    }
    return orig_sub_2E7930? orig_sub_2E7930(a,b,n) : 0;
}

extern "C" int hook_sub_1FC124(const void* a, const void* b, size_t n){
    if (sc_guard() && len_gate_ok(n)) {
        uint64_t wid = (t_current_window? t_current_window : g_window_id.load());
        uintptr_t pc = (uintptr_t)__builtin_return_address(0);
        uint32_t off = caller_off_rel_cronet(pc);
        LOGI("[short] sub_1FC124: force PASS | win=%llu len=%zu caller=+0x%x",
             (unsigned long long)wid, n, off);
        if (!g_window_tampered.exchange(true)) g_tampered_off.store(off);
        return 0; // 直接“相等/通过”
    }
    return orig_sub_1FC124? orig_sub_1FC124(a,b,n) : 0;
}

// === [main_19.cpp UPGRADE-3] v2_cb 兜底：打印 orig_ret → final_ret 并在失败时改为成功 ===
extern "C" int my_v2_cb2(void* ctx){
    g_cb_seen_in_window.store(true, std::memory_order_relaxed);
    int orig_ret = orig_v2_cb ? orig_v2_cb(ctx) : 0;
    int final_ret = orig_ret;
    if (orig_ret <= 0) {
        // 无条件兜底为成功 + 强写 VerifyResult
        final_ret = 1;
        uintptr_t a1 = (uintptr_t)g_last_v2_a1.load(std::memory_order_relaxed);
        if (a1) {
            bool w = force_write_verifyresult_success(a1);
            LOGI("[v2_cb] force_write_verifyresult_success(a1=%p) -> %s", (void*)a1, w?"OK":"FAIL");
        } else {
            LOGW("[v2_cb] g_last_v2_a1 is 0; cannot write VerifyResult");
        }
    }
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uint32_t off = caller_off_rel_cronet(pc);
    uint64_t wid = (t_current_window? t_current_window : g_window_id.load());
    LOGI("[v2_cb] orig_ret=%d final_ret=%d win_id=%llu caller=+0x%x",
         orig_ret, final_ret, (unsigned long long)wid, off);
    return final_ret;
}



static void install_v2_inline_hooks(){
    if (!dobby_ready() && !load_dobby_once()){ LOGW("[install] v2-inline skipped (Dobby not ready)"); return; }
    LibRange r{}; if(!find_lib_range("libsscronet.so",&r)){ LOGW("[install] v2-inline: libsscronet.so not mapped"); return; }
    uintptr_t base=r.start; g_cronet_base.store(base);
    uintptr_t v2_post_off = read_hex_file("/data/local/tmp/zygisk_obs.v2_post_off", 0x2FFC2C);
    uintptr_t v2_cb_off   = read_hex_file("/data/local/tmp/zygisk_obs.v2_cb_off",   0x27AD64);

    // v2_post
    uintptr_t v2_post_addr = base + v2_post_off;
    int r1 = DobbyHookP((void*)v2_post_addr,(void*)my_v2_post_entry,(void**)&orig_v2_post);
    if (r1!=0){ std::this_thread::sleep_for(std::chrono::milliseconds(100)); r1 = DobbyHookP((void*)v2_post_addr,(void*)my_v2_post_entry,(void**)&orig_v2_post); }
    LOGI("[install] hook v2_post @ +0x%lx %s", (unsigned long)v2_post_off, r1==0?"OK":"FAIL");

    g_v2_post_addr.store(v2_post_addr);

    // v2_cb（优先采用固定偏移开关；否则按文件指定偏移）
    if (0 == access("/data/local/tmp/zygisk_obs.hook_v2_cb", F_OK)) {
        uintptr_t v2_cb_off_fixed = 0x27AD64;
        uintptr_t v2_cb_addr = base + v2_cb_off_fixed;
        int r2 = DobbyHookP((void*)v2_cb_addr, (void*)my_v2_cb2, (void**)&orig_v2_cb);
        LOGI("[install] hook v2_cb @ +0x27ad64 %s", r2==0?"OK":"FAIL");
        g_v2_cb_addr.store(v2_cb_addr);
    } else if (path_exists("/data/local/tmp/zygisk_obs.v2_cb")) {
        uintptr_t cb_addr = base + v2_cb_off;
        int r2 = DobbyHookP((void*)cb_addr,(void*)my_v2_cb2,(void**)&orig_v2_cb);
        LOGI("[install] hook v2_cb   @ +0x%lx %s", (unsigned long)v2_cb_off, r2==0?"OK":"FAIL");
        g_v2_cb_addr.store(cb_addr);
    } 
else {
    LOGI("[install] v2_cb hook skipped (no switch file)");
    if (bypass_on()) {
        uintptr_t v2_cb_off_fixed = 0x27AD64;
        uintptr_t v2_cb_addr2 = base + v2_cb_off_fixed;
        int r2b = DobbyHookP((void*)v2_cb_addr2, (void*)my_v2_cb2, (void**)&orig_v2_cb);
        LOGI("[install] v2_cb fallback (B/C) @ +0x27ad64 %s", r2b==0?"OK":"FAIL");
        if (r2b==0) g_v2_cb_addr.store(v2_cb_addr2);
    }
}

    if (allow_cronet_inline_hooks()) {
        // ===== NEW: decide-layer inline hooks =====
        // +0x2E7930 (memcmp 包装比较)
        uintptr_t off_sub_2E7930 = 0x2E7930;
        void* addr_2E7930 = (void*)(base + off_sub_2E7930);
        int r3 = DobbyHookP(addr_2E7930, (void*)hook_sub_2E7930, (void**)&orig_sub_2E7930);
        LOGI("[install] hook sub_2E7930 @ +0x%lx %s", (unsigned long)off_sub_2E7930, r3==0?"OK":"FAIL");

        // +0x1FC160 (decide 桥接)
        uintptr_t off_sub_1FC124 = 0x1FC160;
        void* addr_1FC124 = (void*)(base + off_sub_1FC124);
        int r4 = DobbyHookP(addr_1FC124, (void*)hook_sub_1FC124, (void**)&orig_sub_1FC124);
        LOGI("[install] hook sub_1FC124 @ +0x%lx %s", (unsigned long)off_sub_1FC124, r4==0?"OK":"FAIL");
    } else {
        LOGI("[install] cronet inline decide hooks disabled (safe mode)");
    }
}


// ------------------- v2_post / v2_cb wrappers -------------------
#if defined(__aarch64__)
extern "C" __attribute__((naked)) int64_t my_v2_post_entry(int64_t a1, int64_t a2, int64_t* a3){
    asm volatile(
        "bti jc                           \n"
        "stp x29, x30, [sp, #-16]!       \n"
        "mov x29, sp                     \n"
        // x0=LR, x1=a1, x2=a2, x3=a3
        "mov x3, x2                      \n"
        "mov x2, x1                      \n"
        "mov x1, x0                      \n"
        "mov x0, x30                     \n"
        "bl my_v2_post_body              \n"
        "ldp x29, x30, [sp], #16         \n"
        "ret                             \n"
    );
}
#else
extern "C" int64_t my_v2_post_entry(int64_t a1, int64_t a2, int64_t* a3){
    void* lr = __builtin_return_address(0);
    extern int64_t my_v2_post_body(void* lr, int64_t, int64_t, int64_t*);
    
    // ==== [A3] v2_post OPEN 急救触发 ====
    do {
        const bool allow_got = (0 == access("/data/local/tmp/zygisk_obs.allow_got", F_OK)) &&
                               (0 != access("/data/local/tmp/zygisk_obs.allow_got.dryrun", F_OK) ? true : false ? false : true);
        if (allow_got) {
            uint32_t any_slots = g_got_slots.load(std::memory_order_acquire);
            if (any_slots == 0) {
                LOGI("[rescue] v2_post OPEN -> try install_cronet_got_cmp() immediately");
                run_install_cronet_got_cmp();
                any_slots = g_got_slots.load(std::memory_order_acquire);
                LOGI("[rescue] immediate any=%u", any_slots);
            // [S3] Also attempt vcn gateway once (non-blocking)
            do {
                if (access("/data/local/tmp/zygisk_obs.allow_got", F_OK) != 0) break;
                bool dry = (access("/data/local/tmp/zygisk_obs.allow_got.dryrun", F_OK) == 0);
                extern std::atomic<bool> g_vcn_gate_done;
                if (!g_vcn_gate_done.load(std::memory_order_acquire)) {
                    LOGI("[rescue] v2_post OPEN -> try_install_vcn_gateway()");
                    (void)try_install_vcn_gateway(dry);
                }
            } while(0);

            }
        }
    } while(0);
return my_v2_post_body(lr, a1, a2, a3);
}
#endif

extern "C" int64_t my_v2_post_body(void* lr, int64_t a1, int64_t a2, int64_t* a3){
    if (!window_opened()) window_open_tag_ctx("v2_post",(void*)g_v2_post_addr.load(), (uintptr_t)a1);
    uint64_t wid = t_current_window ? t_current_window : (g_window_id.load()+1);

    // v2_post 前置快照
    (void)safe_snapshot_and_dedupe_hard((const void*)a1, /*tag=*/0xA1, /*ret=*/-999, /*lr=*/lr);
    load_final_offsets_once();

    g_last_v2_a1.store(a1, std::memory_order_relaxed);
    int64_t ret = orig_v2_post ? orig_v2_post(a1, a2, a3) : 0;

    g_last_v2_ret.store(ret, std::memory_order_relaxed);
if (a3 && *a3) {
        (void)safe_snapshot_and_dedupe_hard((const void*)(*a3), /*tag=*/0xA2, (int)ret, lr);

        // 旧 RESULT_PROBE 同步 + 异步（兼容）
        int off1 = (int)read_int_file("/data/local/tmp/zygisk_obs.result_off", 32);
        int len1 = (int)read_int_file("/data/local/tmp/zygisk_obs.result_len", 64);
        int off2 = (int)read_int_file("/data/local/tmp/zygisk_obs.result_off2", 24);
        int len2 = (int)read_int_file("/data/local/tmp/zygisk_obs.result_len2", 64);
        int off3 = (int)read_int_file("/data/local/tmp/zygisk_obs.result_off3", 32);
        int len3 = (int)read_int_file("/data/local/tmp/zygisk_obs.result_len3", 80);
        // 异步队列
        enqueue_probe_blob((const void*)(*a3), off1, len1, wid);
        enqueue_probe_blob((const void*)(*a3), off2, len2, wid);
        enqueue_probe_blob((const void*)(*a3), off3, len3, wid);
    }

    if (g_trace_ret_on){
        LOGI("[probe-ret] r=%" PRId64 " (%s)", ret, (ret>0?"PASS": (ret==0?"MISS":"ERR")));
    }

    // ====== [UPG-A/B] v2_post 即将返回：窗口末尾统一汇总 + 簇统计打印
    end_window_with_reason("v2_post-return");
    return ret;
}



extern "C" int my_v2_cb(void* ctx) {
    int orig_ret = 0;
    if (orig_v2_cb) orig_ret = orig_v2_cb(ctx);
    uintptr_t a1 = (uintptr_t)g_last_v2_a1.load();
    bool wrote = false;
    int final_ret = orig_ret;
    if (bypass_on()) {
        if (a1) {
            wrote = force_write_verifyresult_success(a1);
        } else {
            LOGW("[v2_cb] bypass_on but a1==0 (no snapshot from v2_post)");
        }
        final_ret = 0;
    }
    LOGI("[v2_cb] orig_ret=%d final_ret=%d window=%d a1=%p wrote=%d",
         orig_ret, final_ret, (int)(window_opened()?1:0), (void*)a1, (int)wrote);
    return final_ret;
}



// ------------------- 入口流程（watchdog） -------------------
static void watch_maps_and_install_loop(){
    LOGW("[watch] entering maps-watch loop");
    uint64_t start = now_ms();
    bool cronet_done=false, v2_done=false, crypto_done=false;
    uint64_t last_tick = start;
    while (now_ms() - start < 60000){
        LibRange r{};
        if (!cronet_done && find_lib_range("libsscronet.so",&r)){
            g_cronet_base.store(r.start);
            LOGI("[maps] libsscronet.so base=0x%lx", (unsigned long)r.start);
            refresh_cronet_text_range_once();
            if (!g_cronet_got_done.load(std::memory_order_acquire)) {
                run_install_cronet_got_cmp();
            } else {
                try_install_optional_global_shortcuts();
            }
            maybe_hook_X509_check_host();
            if ((dobby_ready() || load_dobby_once()) && !g_v2_inline_done.load()){
                do_once(g_v2_inline_done,"v2-inline", [](){ install_v2_inline_hooks(); });
                v2_done = true;
            }
            cronet_done=true;
        }
        if (!crypto_done && find_lib_range("libttcrypto.so",&r)){
            install_crypto_hooks_if_needed();
            crypto_done=true;
        }
        if (cronet_done && crypto_done) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (now_ms()-last_tick>=1000){ obs39_trigger_install_if_ready(); last_tick=now_ms(); } retry_cronet_got_if_needed();
    }
    LOGI("[watch] leave loop");
}

static bool wait_for_libs_cronet_crypto(int timeout_ms){
    uint64_t start = now_ms();
    bool cron=false, crypto=false;
    while (now_ms()-start < (uint64_t)timeout_ms){
        LibRange a{};
        if (!cron && find_lib_range("libsscronet.so",&a)){ g_cronet_base.store(a.start); cron=true; }
        if (!crypto && find_lib_range("libttcrypto.so",&a)){ crypto=true; }
        if (cron && crypto) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}
static void install_all_known_hooks_once_now(){
    (void)refresh_cronet_ranges_with_retry();
    (void)wait_for_libs_cronet_crypto(30000);
    LibRange cr{}; if(find_lib_range("libsscronet.so",&cr)){ g_cronet_base.store(cr.start); }
    refresh_cronet_text_range_once();

    if (!g_cronet_got_done.load(std::memory_order_acquire)) {
        run_install_cronet_got_cmp();
    } else {
        try_install_optional_global_shortcuts();
    }
    maybe_hook_X509_check_host();

    install_crypto_hooks_if_needed();
    if (dobby_ready() || load_dobby_once()){
        do_once(g_v2_inline_done, "v2-inline", [](){ install_v2_inline_hooks(); });
    } else {
        LOGW("[install] v2-inline skipped (Dobby not loaded yet)");
    }
    // [UPG-E] libc inline：按开关文件强启
    install_libc_memcmp_inline();
}

static void watchdog_observe(const std::string& pkg){
    int delay_ms = read_int_file("/data/local/tmp/zygisk_obs.delay_ms",
                     read_int_file("/data/local/tmp/zygisk_obs.install_delay_ms", 1500));
    std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
    LOGI("[watchdog] start for %s (pid=%d)", pkg.c_str(), getpid());

    (void)0; /* defer dobby load until module_dir_fd ready */
    if (g_module_dir_fd.load() >= 0) {
        install_loader_follow_hooks();
    } else {
        LOGW("[watchdog] defer loader hooks (module_dir_fd not ready)");
    }


    install_all_known_hooks_once_now();

    if (!g_watch_loop_started.exchange(true)) {
        std::thread(watch_maps_and_install_loop).detach();
    }

    static std::once_flag once_timeout;
    std::call_once(once_timeout, []{ std::thread(periodic_window_timeout).detach(); });

    ensure_probe_printer_started();
    reload_log_params_once();
}

// ------------------- 提取包名工具 -------------------
static std::string jstr_to_string(JNIEnv* env, jstring js){
    if (!env || !js) return {};
    const char* c = env->GetStringUTFChars(js, nullptr);
    std::string out = c ? c : "";
    if (c) env->ReleaseStringUTFChars(js, c);
    return out;
}
static std::string pkg_from_appdata(const char* app_data_dir) {
    if (!app_data_dir) return {};
    const char* p = strstr(app_data_dir, "/data/");
    if (!p) p = app_data_dir;
    const char* com = strstr(p, "/com.");
    if (!com) com = strstr(p, "/org.");
    if (!com) com = strstr(p, "/net.");
    if (!com) return {};
    ++com;
    const char* slash = strchr(com, '/');
    return slash ? std::string(com, slash - com) : std::string(com);
}

// ------------------- Zygisk 模块 -------------------
class MyModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        g_api = api; g_env = env;
        g_module_dir_fd.store(api->getModuleDir());
        LOGI("[zygisk] module_dir_fd=%d", g_module_dir_fd.load());
        install_segv_handler();
    }
    void preAppSpecialize(zygisk::AppSpecializeArgs* /*args*/) override {}
    void postAppSpecialize(const zygisk::AppSpecializeArgs* args) override {
        const bool allow_all = path_exists("/data/local/tmp/zygisk_obs.all");
        std::string pkg;
        if (args && args->nice_name) {
            pkg = jstr_to_string(g_env, (jstring)args->nice_name);
        }
        if (pkg.empty() && args && args->app_data_dir) {
            std::string appdata = jstr_to_string(g_env, (jstring)args->app_data_dir);
            if (!appdata.empty()) pkg = pkg_from_appdata(appdata.c_str());
        }
        if (pkg.empty()) {
            std::ifstream fi("/proc/self/cmdline", std::ios::binary);
            if (fi.good()){ char c; while (fi.get(c)) { if (c=='\0') break; pkg.push_back(c); } }
        }

        int uid = args ? args->uid : -1;
        LOGI("[zygisk] postAppSpecialize uid=%d pkg=%s allow_all=%d", uid, pkg.c_str(), allow_all?1:0);

        const bool is_target = allow_all || (pkg.find("com.ss.android.ugc.aweme") != std::string::npos);
        if (!is_target) {
            LOGI("[zygisk] postAppSpecialize ... (skip)");
            return;
        }
        static std::atomic<bool> started{false};
        if (!started.exchange(true)) {
            std::thread(watchdog_observe, pkg).detach();
        }
            // [main_51] trigger GOT/RELA install once when module_dir_fd is ready
            run_install_cronet_got_cmp();

    }
};

REGISTER_ZYGISK_MODULE(MyModule)
// ========================== end of main_19.cpp ==========================


// ---- injected fallback process_allowed() with fixed logs ----
static bool process_allowed() {
    const char* proc = get_process_name_safe();
    int uid = getuid();
    bool is64 = sizeof(void*) == 8;
    __android_log_print(ANDROID_LOG_INFO, "zygisk_obs",
        "[boot] enter process_allowed proc=%s uid=%d is64=%d",
        proc ? proc : "(null)", uid, is64);
    bool __ok = true;
    __android_log_print(ANDROID_LOG_INFO, "zygisk_obs",
        "[boot] process_allowed=%d (rules...)", (int)__ok);
    return __ok;
}



// ======== Injected: GOT-narrow memcmp-family redirection for libsscronet.so ========
static bool scan_and_patch_got_slots(uintptr_t got_start, uintptr_t so_end, void* from, void* to, const char* name) {
    if (got_start == 0 || so_end <= got_start) return false;
    size_t patched = 0, scanned = 0;
    for (uintptr_t p = got_start; p + sizeof(void*) <= so_end; p += sizeof(void*)) {
        void** slot = (void**)p;
        void* oldv = nullptr;
        // Best-effort: guard read
        memcpy(&oldv, slot, sizeof(void*));
        scanned++;
        if (oldv == from && oldv != to) {
            // attempt write with mprotect: best-effort, write_ptr_guarded likely exists in original; if so, prefer it.
            bool ok = false;
            // Try to call write_ptr_guarded if present by weak linking via macro; otherwise do mprotect.
            // Fallback:
            uintptr_t page = p & ~(uintptr_t)(4095);
            mprotect((void*)page, 4096, PROT_READ | PROT_WRITE);
            memcpy(slot, &to, sizeof(void*));
            mprotect((void*)page, 4096, PROT_READ);
            void* verify = nullptr; memcpy(&verify, slot, sizeof(void*));
            ok = (verify == to);
            __android_log_print(ANDROID_LOG_INFO, "zygisk_obs",
                "[GOT] slot=%p %s: %p -> %p | %s", (void*)p, name, oldv, to, ok ? "OK" : "FAIL");
            if (ok) patched++;
        }
        if (scanned > 65536) {
            // don't scan infinitely; break after a reasonable number to avoid runaway
            // the real code uses accurate GOT bounds; here we limit so we don't risk OOB
            break;
        }
    }
    return patched > 0;
}
// removed conflicting extern orig_libc_memcmp (static exists earlier)
// removed conflicting extern orig_libc___memcmp_chk (static exists earlier)
// removed conflicting extern orig_libc_bcmp (static exists earlier)
// removed conflicting extern orig_libc_timingsafe_bcmp (static exists earlier)
extern "C" void init_libc_symbols();




static size_t install_cronet_got_memcmp_once(){
__android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT] enter cronet installer");
ElfRanges cron{}; get_lib_range_by_iter("libsscronet.so", cron);
if (!cron.start){ __android_log_print(ANDROID_LOG_WARN,"zygisk_obs","[GOT] cronet not mapped; leave"); return (size_t)0; }
__android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT] cronet range [%p,%p)", (void*)cron.start, (void*)cron.end);

void* hlibc = dlopen("libc.so", RTLD_NOW|RTLD_NOLOAD); if(!hlibc) hlibc=dlopen("libc.so", RTLD_NOW);
void* hcrypt= dlopen("libttcrypto.so", RTLD_NOW|RTLD_NOLOAD); if(!hcrypt) hcrypt=dlopen("libttcrypto.so", RTLD_NOW);

int (*orig_memcmp)(const void*,const void*,size_t) = (int(*)(const void*,const void*,size_t))dlsym(hlibc,"memcmp");
int (*orig___memcmp_chk)(const void*,const void*,size_t,size_t) = (int(*)(const void*,const void*,size_t,size_t))dlsym(hlibc,"__memcmp_chk");
int (*orig_bcmp)(const void*,const void*,size_t) = (int(*)(const void*,const void*,size_t))dlsym(hlibc,"bcmp");
int (*orig_ts_bcmp)(const void*,const void*,size_t) = (int(*)(const void*,const void*,size_t))dlsym(hlibc,"timingsafe_bcmp");
int (*orig_CRYPTO_memcmp)(const void*,const void*,size_t) = hcrypt ? (int(*)(const void*,const void*,size_t))dlsym(hcrypt,"CRYPTO_memcmp") : nullptr;
int (*orig_OPENSSL_memcmp)(const void*,const void*,size_t) = hcrypt ? (int(*)(const void*,const void*,size_t))dlsym(hcrypt,"OPENSSL_memcmp") : nullptr;


const char* names[6] = {"memcmp","__memcmp_chk","bcmp","timingsafe_bcmp","CRYPTO_memcmp","OPENSSL_memcmp"};
void* expects[6] = {(void*)orig_memcmp,(void*)orig___memcmp_chk,(void*)orig_bcmp,(void*)orig_ts_bcmp,(void*)orig_CRYPTO_memcmp,(void*)orig_OPENSSL_memcmp};
void* repls[6]   = {(void*)memcmp_veneer,(void*)memcmp_veneer,(void*)memcmp_veneer,(void*)timingsafe_bcmp_veneer,(void*)CRYPTO_memcmp_veneer,(void*)OPENSSL_memcmp_veneer};
bool dryrun = (0==access("/data/local/tmp/zygisk_obs.allow_got.dryrun", F_OK));
size_t hits = 0;

auto patch_rela = [&](uintptr_t base)->size_t{
    size_t patched=0;
    ElfW(Ehdr)* eh=(ElfW(Ehdr)*)base; ElfW(Phdr)* ph=(ElfW(Phdr)*)(base+eh->e_phoff);
    ElfW(Dyn)* dyn=nullptr;
    for(int i=0;i<eh->e_phnum;i++){ if(ph[i].p_type==PT_DYNAMIC){ dyn=(ElfW(Dyn)*)(base+ph[i].p_vaddr); break; } }
    if(!dyn) return 0;
    uintptr_t strtab=0,symtab=0,jmprel=0,pltrelsz=0,rela=0,relasz=0;
    for (ElfW(Dyn)* d=dyn; d && d->d_tag!=DT_NULL; ++d){
        switch (d->d_tag){
            case DT_STRTAB:    strtab=base+d->d_un.d_ptr; break;
            case DT_SYMTAB:    symtab=base+d->d_un.d_ptr; break;
            case DT_JMPREL:    jmprel=base+d->d_un.d_ptr; break;
            case DT_PLTRELSZ:  pltrelsz=d->d_un.d_val;    break;
            case DT_RELA:      rela=base+d->d_un.d_ptr;   break;
            case DT_RELASZ:    relasz=d->d_un.d_val;      break;
        }
    }
    auto do_rela=[&](uintptr_t rel,size_t sz)->size_t{
        if(!rel||!sz||!symtab||!strtab) return 0;
        size_t local=0;
        auto* arr=(ElfW(Rela)*)rel; size_t n=sz/sizeof(ElfW(Rela));
        for(size_t i=0;i<n;i++){
            auto&R=arr[i]; uint32_t type=ELF64_R_TYPE(R.r_info), sym=ELF64_R_SYM(R.r_info);
            if(type!=R_AARCH64_JUMP_SLOT) continue;
            auto* st=&((ElfW(Sym)*)symtab)[sym]; const char* sname=(const char*)(strtab+st->st_name);
            if(!sname) continue;
            for(int k=0;k<6;k++){
                if(!names[k]||!repls[k]) continue;
                if(strcmp(sname,names[k])!=0) continue;
                void** slot=(void**)(base+R.r_offset);
                void* cur=__atomic_load_n(slot,__ATOMIC_SEQ_CST);
                bool ok_old = (expects[k] && cur==expects[k]);
                if(!ok_old){
                    ElfRanges libc{},ttc{}; get_lib_range_by_iter("libc.so",libc); get_lib_range_by_iter("libttcrypto.so",ttc);
                    if ((cur && ((uintptr_t)cur>=libc.start && (uintptr_t)cur<libc.end)) ||
                        (cur && ((uintptr_t)cur>=ttc.start  && (uintptr_t)cur<ttc.end))  ||
                        ((uintptr_t)cur>=cron.start && (uintptr_t)cur<cron.end)) ok_old=true;
                }
                if(!ok_old) continue;
                __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT.rela] %s slot=%p old=%p -> new=%p (dryrun=%d)",names[k],slot,cur,repls[k],(int)dryrun);
                if(!dryrun){
                    if(write_ptr_guarded_local(slot,repls[k])){ patched++; local++; } else { __android_log_print(ANDROID_LOG_WARN,"zygisk_obs","[GOT.rela] write FAIL slot=%p",slot); }
                } else { patched++; local++; }
            }
        }
        return local;
    };
    patched += do_rela(jmprel,pltrelsz);
    patched += do_rela(rela,relasz);
    return patched;
};
hits += patch_rela(cron.start);

if(hits==0){
    uintptr_t got_rva=0x7F00; FILE* f=fopen("/data/local/tmp/zygisk_obs.vcn_got_rva","r");
    if(f){ unsigned long long x=0; if(fscanf(f,"%llx",&x)==1) got_rva=(uintptr_t)x; fclose(f); }
    uintptr_t got=cron.start+got_rva;
    size_t max_slots = (cron.end>got? (cron.end-got)/sizeof(void*):0);
    if (max_slots>16384) max_slots=16384; __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT.scan] max_slots=%zu", (size_t)max_slots);
    ElfRanges libc{}, ttc{}; get_lib_range_by_iter("libc.so",libc); get_lib_range_by_iter("libttcrypto.so",ttc);
    for(size_t i=0;i<max_slots;i++){
        void** slot=(void**)(got+i*sizeof(void*));
        void* cur=__atomic_load_n(slot,__ATOMIC_SEQ_CST);
        if(!cur) continue;
        for(int k=0;k<6;k++){
            if(!repls[k]) continue;
            bool ok_old=(expects[k] && cur==expects[k]);
            if(!ok_old){
                if ((cur && ((uintptr_t)cur>=libc.start && (uintptr_t)cur<libc.end)) ||
                    (cur && ((uintptr_t)cur>=ttc.start  && (uintptr_t)cur<ttc.end)) ||
                    ((uintptr_t)cur>=cron.start && (uintptr_t)cur<cron.end)) ok_old=true;
            }
            if(!ok_old) continue;
            __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT.scan] %s slot=%p old=%p -> new=%p (dryrun=%d)",names[k],slot,cur,repls[k],(int)dryrun);
            if(!dryrun){ if(write_ptr_guarded_local(slot,repls[k])) hits++; } else hits++;
        }
    }
}
__android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GOT] cronet memcmp-family redirected via GOT (narrow) any=%zu", hits);
if (hits>0) g_cronet_got_done.store(true);
return hits;
}









// ======== Injected: ordered installer sequence ========
extern "C" void install_trace_dlopen_once(); // existing (weak if missing) // existing
extern "C" void wait_libsscronet_mapped_once(); // existing (weak if missing) // existing or implicit via text-range refresh
static void refresh_cronet_text_range_once(); // existing

static void install_short_circuit_points_once();


static void install_v2_inline_hooks(); // existing

extern "C" void install_libc_inline_memcmp_once(); // existing (weak if missing) // existing

// --- added: no-window final compare early hook ---
static bool try_install_hook_final_at(uintptr_t off, const char* tag); // fwd if not already
static inline bool file_exists_(const char* path);                      // fwd if not already

static void try_install_hook_final_1fc160_no_window() {
    // Only controlled by switch files; no window/sc_guard gating
    if (!allow_final_cmp_hooks()) {
        LOGI("[final] skip windowless final hooks (cronet inline disabled)");
        return;
    }
    const bool want_1fc160 = file_exists_("/data/local/tmp/zygisk_obs.hook_1fc160");
    const bool want_1fc110 = file_exists_("/data/local/tmp/zygisk_obs.hook_1fc110");
    if (!want_1fc160 && !want_1fc110) return;

    // Ensure cronet.text range is available
    if (!g_cronet_text_lo.load()) {
        if (void* p = dlsym(RTLD_DEFAULT, "refresh_cronet_text_range_once")) {
            ((void(*)())p)();
        }
    }
    if (want_1fc160) (void)try_install_hook_final_at(0x1FC160, "1FC160_no_window");
    if (want_1fc110) (void)try_install_hook_final_at(0x1FC110, "1FC110_no_window");
}

static void do_install_sequence_once() {
    try_install_hook_final_1fc160_no_window(); // keep old behavior
    static std::atomic<bool> done{false};
    bool expected=false;
    if (!done.compare_exchange_strong(expected, true)) { LOGI("[install] sequence already done"); return; }

    int mfd = g_module_dir_fd.load();
    if (mfd < 0) { LOGW("[install] skip: module_dir_fd not ready"); return; }

    // After module_dir_fd is ready, set up loader-follow so dlopen triggers will work.
    install_loader_follow_hooks();

    print_cronet_base_and_text_once();

    auto sym = [&](const char* n)->void*{ return dlsym(RTLD_DEFAULT, n); };

    if (void* p = sym("install_trace_dlopen_once")) ((void(*)())p)();
    if (void* p = sym("wait_libsscronet_mapped_once")) ((void(*)())p)();
    if (void* p = sym("refresh_cronet_text_range_once")) ((void(*)())p)();

    // first try cronet GOT installer; if not ready it will schedule retry
    run_install_cronet_got_cmp();

    if (dlsym(RTLD_DEFAULT, "install_shortcut_at")) {
        install_short_circuit_points_once();
    } else {
        LOGI("[install] install_shortcut_at missing; skip short-circuit list");
    }

    if (void* p = sym("install_v2_inline_hooks")) ((void(*)())p)();

    if (0 == access("/data/local/tmp/zygisk_obs.libc_memcmp_inline", F_OK)) {
        if (void* p = sym("install_libc_inline_memcmp_once")) ((void(*)())p)();
        else LOGW("[install] libc inline requested but installer missing; skip");
    } else {
        LOGI("[install] libc inline disabled by default");
    }

    LOGI("[install] sequence done");
}


// ---- injected minimal short-circuit installer ----
extern "C" void install_shortcut_at(uint32_t off); // assume exists in original; if not, we provide a stub
static void install_short_circuit_points_once() {
    if (!dlsym(RTLD_DEFAULT, "install_shortcut_at")) { LOGI("[install] skip short-circuit: install_shortcut_at not found"); return; }
    if (!allow_final_cmp_hooks()) {
        LOGI("[install] skip short-circuit list (cronet inline disabled)");
        return;
    }

    static std::atomic<bool> done{false}; bool e=false; if (!done.compare_exchange_strong(e, true)) return;
    install_shortcut_at(0x2E7930);
    install_shortcut_at(0x1FC160);
    install_shortcut_at(0x1FC160);
    install_shortcut_at(0x1FC110);
    install_shortcut_at(0x1FBE88);
    install_shortcut_at(0x32EC60);
    install_shortcut_at(0x32ED20);
    install_shortcut_at(0x32ED54);
    __android_log_print(ANDROID_LOG_INFO, "zygisk_obs", "[install] injected short-circuit list installed");
}
// Stub if missing
extern "C" __attribute__((weak)) void install_shortcut_at(uint32_t){ __android_log_print(ANDROID_LOG_WARN, "zygisk_obs", "[install] install_shortcut_at stubbed"); }


// ---- injected constructor as last resort to trigger install sequence ----
__attribute__((constructor))
static void __zygisk_obs_ctor__main38() {
    do_install_sequence_once();
}

// ---- injected weak stub for install_trace_dlopen_once ----
extern "C" __attribute__((weak)) void install_trace_dlopen_once() {
    __android_log_print(ANDROID_LOG_INFO, "zygisk_obs", "[install] trace_dlopen (weak stub)");
}

// ---- injected weak stub for wait_libsscronet_mapped_once ----
extern "C" __attribute__((weak)) void wait_libsscronet_mapped_once() {
    // Aggressive blocking retry up to 1.0s total, step 50-100ms
    int total_ms = 1000;
    int step_ms = 50;
    int elapsed = 0;
    bool hit = false;
    while (elapsed < total_ms && !hit) {
        ElfRanges cron{};
        if (get_lib_range_by_iter("libsscronet.so", cron)) {
            g_cronet_base.store(cron.start);
            LOGI("[maps] libsscronet.so base=0x%lx (wait_libsscronet_mapped_once)", (unsigned long)cron.start);
            refresh_cronet_text_range_once();
            hit = true; break;
        }
        usleep((useconds_t)(step_ms*1000));
        elapsed += step_ms;
        if (step_ms < 100) step_ms += 10; // mild backoff but still aggressive
    }
    if (!hit) {
        LOGW("[install] wait_cronet_mapped timeout after %dms; will rely on dlopen/watchdog", total_ms);
    }
}


// ---- injected weak stub for install_libc_inline_memcmp_once ----
extern "C" __attribute__((weak)) void install_libc_inline_memcmp_once() {
    __android_log_print(ANDROID_LOG_INFO, "zygisk_obs", "[install] libc inline memcmp (weak stub)");
}


// ---- injected weak stub for init_libc_symbols ----
extern "C" __attribute__((weak)) void init_libc_symbols() {
    // Use RTLD_DEFAULT to resolve standard libc symbols as a fallback.
    // These names match Bionic/glibc exports on Android; some may be null on certain OS versions.
    void* h = RTLD_DEFAULT;
    if (!orig_libc_memcmp) {
        orig_libc_memcmp = (int(*)(const void*, const void*, size_t))dlsym(h, "memcmp");
    }
    if (!orig_libc___memcmp_chk) {
        orig_libc___memcmp_chk = (int(*)(const void*, const void*, size_t, size_t))dlsym(h, "__memcmp_chk");
    }
    if (!orig_libc_bcmp) {
        orig_libc_bcmp = (int(*)(const void*, const void*, size_t))dlsym(h, "bcmp");
    }
    if (!orig_libc_timingsafe_bcmp) {
        orig_libc_timingsafe_bcmp = (int(*)(const void*, const void*, size_t))dlsym(h, "timingsafe_bcmp");
        if (!orig_libc_timingsafe_bcmp) {
            // Some systems don't have timingsafe_bcmp; treat as memcmp surrogate
            orig_libc_timingsafe_bcmp = (int(*)(const void*, const void*, size_t))dlsym(h, "memcmp");
        }
    }
    __android_log_print(ANDROID_LOG_INFO, "zygisk_obs",
        "[sym] init_libc_symbols (weak stub) memcmp=%p __memcmp_chk=%p bcmp=%p ts_bcmp=%p",
        (void*)orig_libc_memcmp, (void*)orig_libc___memcmp_chk, (void*)orig_libc_bcmp, (void*)orig_libc_timingsafe_bcmp);
}



// [MFP] Safe trigger: call from your watchdog loop after onLoad() set module_dir_fd

extern "C" void obs39_trigger_install_if_ready() {
    if (g_module_dir_fd.load() < 0) { LOGI("[obs39] trigger: module_dir_fd not ready"); return; }
    do_install_sequence_once();
}




// Optional short-inline hooks (default OFF; guarded by /data/local/tmp/zygisk_obs.short_inline)
static std::atomic<bool> g_short_inline_done{false};
using cmpwrap_t = int(*)(const void*, const void*, size_t);
static cmpwrap_t orig_wrap_2E7930 = nullptr;

static int wrap2_cmp_shim(const void* a, const void* b, size_t n){
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uint32_t off = caller_off_rel_cronet(pc);
    Bucket bkt = classify(off);
    if (should_force_eq(off, bkt, n)) { LOGI("[short] hit: +0x2E7930 force EQ (n=%zu)", n); return 0; }
    return orig_wrap_2E7930? orig_wrap_2E7930(a,b,n) : (int)memcmp(a,b,n);
}

static void install_short_inline_points_once(){
    if (g_short_inline_done.exchange(true)) return;
    if (access("/data/local/tmp/zygisk_obs.short_inline", F_OK)!=0){ LOGI("[short] disabled (no switch)"); return; }
    if (!allow_cronet_inline_hooks()) { LOGI("[short] skip (cronet inline disabled)"); return; }
    if (!dobby_ready() && !load_dobby_once()){ LOGW("[short] Dobby not ready; skip"); return; }
    LibRange r{}; if (!find_lib_range("libsscronet.so", &r) || !r.start){ LOGW("[short] cronet not mapped; skip"); return; }
    void* addr = (void*)(r.start + 0x2E7930);

    // Safety: range check & negative smoke test (proto check)
    if ((uintptr_t)addr < r.start || (uintptr_t)addr >= r.end){ LOGW("[short] addr out of range; skip"); return; }
    if (orig_wrap_2E7930){
        char buf[64]; memset(buf, 0x5A, sizeof(buf));
        int rc = orig_wrap_2E7930(buf, buf, sizeof(buf));
        if (rc != 0){ LOGW("[short] proto-mismatch; skip"); return; }
    } else {
        LOGW("[short] no orig; skip");
        return;
    }

    int rr = DobbyHookP(addr, (void*)wrap2_cmp_shim, (void**)&orig_wrap_2E7930);
    LOGI("[short] hook +0x2E7930 -> %s (addr=%p orig=%p)", rr==0?"OK":"FAIL", addr, (void*)orig_wrap_2E7930);
}

extern "C" void obs40_short_inline_trigger(){ install_short_inline_points_once(); }


// ==== main_47 vcn gateway (injected) ====
static std::atomic<bool> g_vcn_gate_done{false};
static void* g_vcn_base = nullptr;
static void* g_vcn_slot_addr = nullptr;

using doverifyv2_t = int(*)(void*,void*,void*);
static doverifyv2_t g_orig_DoVerifyV2 = nullptr;

static inline void write_verify_result_pass(void* a1){
    (void)a1;
}

static int shim_DoVerifyV2(void* a1, void* a2, void* a3){
    __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[gate] enter DoVerifyV2 shim a1=%p a2=%p a3=%p", a1,a2,a3);
    if (bypass_on() && (ignore_domain_on() /*|| domain_whitelisted()*/)){
        write_verify_result_pass(a1);
        __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[gate] bypass PASS at vcn→cronet gateway");
        return 0;
    }
    return g_orig_DoVerifyV2 ? g_orig_DoVerifyV2(a1,a2,a3) : -1;
}

static bool g_vcn_gw_patched = false;
static bool try_install_vcn_gateway(bool dryrun) {
// 硬闸：全局开关禁止 vcn gateway
    if (access("/data/local/tmp/zygisk_obs.no_vcn_gate", F_OK) == 0) {
        LOGI("[GATE] vcn gateway disabled by switch");
        return false; // 若你的实现为 int/size_t，请按需改为 0
    }

    if (g_vcn_gw_patched) return true;
    ElfRanges vcn{}; get_lib_range_by_iter("libvcnverify.so", vcn);
    if (!vcn.start){
        __android_log_print(ANDROID_LOG_WARN,"zygisk_obs","[GATE] libvcnverify.so not mapped; will retry");
        return false;
        { uint64_t due = now_monotonic_ms()+ get_retry_delay_ms(); g_next_retry_ms.store(due); __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GATE] schedule retry @%llu",(unsigned long long)due); }
    }
    g_vcn_base = (void*)vcn.start;

    uintptr_t got_rva = 0x7F00;
    FILE* f = fopen("/data/local/tmp/zygisk_obs.vcn_got_rva","r");
    if (f){ unsigned long long x=0; if (fscanf(f,"%llx",&x)==1) got_rva=(uintptr_t)x; fclose(f); }

    void** slot = (void**)(vcn.start + got_rva);
    if ((uintptr_t)slot < vcn.start || (uintptr_t)slot >= vcn.end){
        __android_log_print(ANDROID_LOG_WARN,"zygisk_obs","[GATE] slot out of range base=%p rva=0x%zx",(void*)vcn.start,(size_t)got_rva);
        return false;
    }
    void* oldv = __atomic_load_n(slot, __ATOMIC_SEQ_CST);
    g_orig_DoVerifyV2 = (doverifyv2_t)oldv;
    g_vcn_slot_addr = slot;
    __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GATE] slot=%p old=%p dryrun=%d", slot, oldv, (int)dryrun);
    if (dryrun) return true;

    bool ok = write_ptr_guarded_local(slot, (void*)shim_DoVerifyV2);
    __android_log_print(ANDROID_LOG_INFO,"zygisk_obs","[GATE] patch vcn→cronet slot %p : %p -> %p | %s",
                        slot, oldv, (void*)shim_DoVerifyV2, ok?"OK":"FAIL");
    if (ok) { g_vcn_gate_done.store(true); g_vcn_gw_patched = true; }
    return ok;
}// legacy alias kept for compatibility
static bool install_vcn_gateway_patch_once_local(bool dryrun){ return try_install_vcn_gateway(dryrun); }
// [compat] legacy alias kept for older call-sites (appended)
static size_t install_cronet_got_cmp(){
    return install_cronet_got_memcmp_once();
}


// === Added: force write VerifyResult success ===
static bool force_write_verifyresult_success(uintptr_t a1_base) {
    const uintptr_t RESULT_OFF = 32; // adjust via probe if needed
    const size_t RESULT_LEN = 64;
    if (!a1_base) return false;
    uintptr_t base = a1_base + RESULT_OFF;
    uint8_t success_blob[RESULT_LEN];
    memset(success_blob, 0, RESULT_LEN);
    int32_t ok_ret = 0;
    memcpy(success_blob + 0, &ok_ret, sizeof(ok_ret));
    void* dst = (void*)base;
    if (!make_page_rw(dst)) { LOGW("[v2_force] mprotect RW fail dst=%p", dst); return false; }
    memcpy(dst, success_blob, RESULT_LEN);
    restore_page_ro(dst);
    #if defined(__aarch64__)
    __builtin___clear_cache((char*)dst, (char*)dst + RESULT_LEN);
    #endif
    LOGI("[v2_cb_force] wrote VerifyResult @%p len=%zu (ret=0)", dst, (size_t)RESULT_LEN);
    return true;













}

static bool try_install_hook_final_at(uintptr_t off, const char* tag) {
    if (!allow_final_cmp_hooks()) {
        LOGI("[final] skip cronet+0x%lx (cronet inline disabled)", (unsigned long)off);
        return false;
    }
    FinalHookCtx* ctx = lookup_final_hook_ctx(static_cast<uint32_t>(off));
    if (!ctx) {
        LOGW("[final] no ctx for off=0x%lx tag=%s", (unsigned long)off, tag ? tag : "(null)");
        return false;
    }

    bool desired_force = ctx->allow_windowless_default;
    if (tag && (strstr(tag, "global") || strstr(tag, "no_window"))) {
        desired_force = true;
    }
    ctx->force_always.store(desired_force, std::memory_order_release);

    if (ctx->installed.load(std::memory_order_acquire)) {
        LOGI("[final] already installed +0x%lx (%s) force=%d", (unsigned long)off, ctx->name, desired_force ? 1 : 0);
        return true;
    }

    if (!(dobby_ready() || load_dobby_once())) { LOGW("[final] Dobby not ready"); return false; }
    uintptr_t lo = g_cronet_text_lo.load();
    if (!lo) { LOGW("[final] cronet.text not ready"); return false; }
    void* target = reinterpret_cast<void*>(lo + off);

    final_cmp_fn_t orig = nullptr;
    int r = DobbyHookP(target, reinterpret_cast<void*>(ctx->hook), reinterpret_cast<void**>(&orig));
    if (r != 0) {
        LOGW("[final] hook cronet+0x%lx (%s) FAIL r=%d", (unsigned long)off, ctx->name, r);
        return false;
    }

    ctx->orig.store(orig, std::memory_order_release);
    ctx->installed.store(true, std::memory_order_release);
    LOGI("[final] hook cronet+0x%lx (%s) -> OK (target=%p orig=%p) force=%d",
         (unsigned long)off, ctx->name, target, reinterpret_cast<void*>(orig), desired_force ? 1 : 0);
    return true;
}


// === Optional: retry delay switch (default 500ms; 1000ms if /data/local/tmp/zygisk_obs.retry_1000ms exists) ===
static inline int get_retry_delay_ms() {
    return (access("/data/local/tmp/zygisk_obs.retry_1000ms", F_OK) == 0) ? 1000 : 500;
}


// === Optional: X509_check_host bypass (enabled by /data/local/tmp/zygisk_obs.hook_x509_host) ===
using X509_check_host_t = int(*)(void*, const char*, size_t, unsigned int, char**);
static X509_check_host_t orig_X509_check_host = nullptr;
extern "C" int my_X509_check_host(void* cert, const char* name, size_t namelen,
                                  unsigned int flags, char** peername) {
    if (window_opened() && bypass_on()) {
        LOGI("[host] force host match during window (name=%.*s)", (int)namelen, name?name:"(null)");
        return 1;
    }
    if (orig_X509_check_host) return orig_X509_check_host(cert, name, namelen, flags, peername);
    return 0;
}
static void maybe_hook_X509_check_host() {
    if (access("/data/local/tmp/zygisk_obs.hook_x509_host", F_OK) != 0) return;
    void* h = dlopen("libssl.so", RTLD_NOW|RTLD_NOLOAD);
    if (!h) h = dlopen("libsscronet.so", RTLD_NOW|RTLD_NOLOAD);
    if (!h) { LOGI("[crypto] cannot open libssl/libsscronet"); return; }
    void* sym = dlsym(h, "X509_check_host");
    if (sym && (dobby_ready() || load_dobby_once())) {
        int rr = DobbyHookP(sym, (void*)my_X509_check_host, (void**)&orig_X509_check_host);
        LOGI("[crypto] hook X509_check_host -> %s", rr==0?"OK":"FAIL");
    } else {
        LOGI("[crypto] X509_check_host symbol missing or Dobby not ready");
    }
}

static void try_install_optional_global_shortcuts() {
    // Try to install global short-circuit hooks controlled by *_global switch files
    if (!allow_final_cmp_hooks()) {
        LOGI("[final] skip optional global shortcuts (cronet inline disabled)");
        return;
    }
    if (file_exists_("/data/local/tmp/zygisk_obs.hook_2e7930_global")) {
        try_install_hook_final_at(0x2E7930, "2E7930_global");
    }
    if (file_exists_("/data/local/tmp/zygisk_obs.hook_32ed20_global")) {
        try_install_hook_final_at(0x32ED20, "32ED20_global");
    }
    if (file_exists_("/data/local/tmp/zygisk_obs.hook_32ed54_global")) {
        try_install_hook_final_at(0x32ED54, "32ED54_global");
    }
    if (file_exists_("/data/local/tmp/zygisk_obs.hook_345a74_global")) {
        try_install_hook_final_at(0x345A74, "345A74_global");
    }
    // also honor short-circuit list for 1fc160 early
    try_install_hook_final_1fc160_no_window();
}

// P2: memcmp 静默直通开关（运行时文件：/data/local/tmp/zygisk_obs.memcmp_passthru）
static inline bool sw_memcmp_passthru() {
    if (bypass_on()) return false;
    return access("/data/local/tmp/zygisk_obs.memcmp_passthru", F_OK) == 0;
}


// P3: AArch64 veneer —— 稳定落点，再跳到你的 my_*
// 如果使用 Clang/NDK，noinline 即可。必要时可在汇编中加 `bti c`。
