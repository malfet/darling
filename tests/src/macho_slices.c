// Copyright (C) 2026 Nikita Shulga
//
// macho_for_each_slice, macho_best_slice and their _in_fd variants from
// <mach-o/utils.h> (libdyld), checked against the contract documented in that
// header on thin, universal (32- and 64-bit) and non-Mach-O files written to a
// temporary directory.

#include <mach-o/utils.h>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SLICE_ALIGN 0x1000
#define SLICE_SIZE 0x1000
#define MAX_SLICES 4

#if defined(__arm64__)
#define NATIVE_CPU CPU_TYPE_ARM64
#define NATIVE_SUB CPU_SUBTYPE_ARM64_ALL
#define FOREIGN_CPU CPU_TYPE_X86_64
#define FOREIGN_SUB CPU_SUBTYPE_X86_64_ALL
#elif defined(__x86_64__)
#define NATIVE_CPU CPU_TYPE_X86_64
#define NATIVE_SUB CPU_SUBTYPE_X86_64_ALL
#define FOREIGN_CPU CPU_TYPE_ARM64
#define FOREIGN_SUB CPU_SUBTYPE_ARM64_ALL
#else
#error unsupported architecture
#endif

static int g_failures = 0;
static char g_dir[PATH_MAX];
static const char* g_mode = "";
static char g_names[16][32];
static int g_name_count = 0;

static void check(bool ok, const char* what)
{
	if (!ok) {
		printf("FAIL (%s): %s\n", g_mode, what);
		g_failures++;
	}
}

struct slice {
	cpu_type_t cputype;
	cpu_subtype_t cpusubtype;
	uint32_t filetype;
	bool archive;  // a static library ("!<arch>\n") instead of a Mach-O image
};

// A 64-bit Mach-O header with an LC_BUILD_VERSION for macOS, padded to SLICE_SIZE.
static void fill_slice(uint8_t* p, const struct slice* s)
{
	memset(p, 0, SLICE_SIZE);
	if (s->archive) {
		memcpy(p, "!<arch>\n", 8);
		return;
	}

	struct mach_header_64* mh = (struct mach_header_64*) p;
	struct build_version_command* bv = (struct build_version_command*) (mh + 1);

	mh->magic = MH_MAGIC_64;
	mh->cputype = s->cputype;
	mh->cpusubtype = s->cpusubtype;
	mh->filetype = s->filetype;
	mh->ncmds = 1;
	mh->sizeofcmds = sizeof(*bv);
	bv->cmd = LC_BUILD_VERSION;
	bv->cmdsize = sizeof(*bv);
	bv->platform = PLATFORM_MACOS;
	bv->minos = 0x000b0000;
	bv->sdk = 0x000b0000;
}

static const char* write_file(const char* name, const void* data, size_t size)
{
	static char path[PATH_MAX];
	int i;
	for (i = 0; i < g_name_count && strcmp(g_names[i], name) != 0; i++)
		;
	if (i == g_name_count && g_name_count < 16)
		strlcpy(g_names[g_name_count++], name, sizeof(g_names[0]));
	snprintf(path, sizeof(path), "%s/%s", g_dir, name);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || write(fd, data, size) != (ssize_t) size) {
		perror(path);
		exit(2);
	}
	close(fd);
	return path;
}

static const char* write_thin(const char* name, const struct slice* s)
{
	uint8_t buf[SLICE_SIZE];
	fill_slice(buf, s);
	return write_file(name, buf, sizeof(buf));
}

// A universal file with the slices at SLICE_ALIGN-aligned offsets, in order.
static const char* write_fat(const char* name, bool fat64, const struct slice* slices, int count)
{
	static uint8_t buf[SLICE_ALIGN * (MAX_SLICES + 1)];
	struct fat_header* fh = (struct fat_header*) buf;

	memset(buf, 0, sizeof(buf));
	fh->magic = OSSwapHostToBigInt32(fat64 ? FAT_MAGIC_64 : FAT_MAGIC);
	fh->nfat_arch = OSSwapHostToBigInt32(count);
	for (int i = 0; i < count; i++) {
		uint64_t offset = SLICE_ALIGN * (i + 1);
		if (fat64) {
			struct fat_arch_64* a = (struct fat_arch_64*) (fh + 1) + i;
			a->cputype = OSSwapHostToBigInt32(slices[i].cputype);
			a->cpusubtype = OSSwapHostToBigInt32(slices[i].cpusubtype);
			a->offset = OSSwapHostToBigInt64(offset);
			a->size = OSSwapHostToBigInt64(SLICE_SIZE);
			a->align = OSSwapHostToBigInt32(12);
		} else {
			struct fat_arch* a = (struct fat_arch*) (fh + 1) + i;
			a->cputype = OSSwapHostToBigInt32(slices[i].cputype);
			a->cpusubtype = OSSwapHostToBigInt32(slices[i].cpusubtype);
			a->offset = OSSwapHostToBigInt32((uint32_t) offset);
			a->size = OSSwapHostToBigInt32(SLICE_SIZE);
			a->align = OSSwapHostToBigInt32(12);
		}
		fill_slice(buf + offset, &slices[i]);
	}
	return write_file(name, buf, SLICE_ALIGN * (count + 1));
}

struct seen {
	int calls;
	cpu_type_t cputype[MAX_SLICES];
	uint64_t offset[MAX_SLICES];
	size_t size[MAX_SLICES];
	bool archive[MAX_SLICES];
};

// Runs macho_for_each_slice, or macho_for_each_slice_in_fd on the opened file,
// stopping after stop_after calls (0: never).
static int for_each(const char* path, bool by_fd, int stop_after, struct seen* seen)
{
	__block struct seen s = { 0 };
	void (^cb)(const struct mach_header*, uint64_t, size_t, bool*) =
		^(const struct mach_header* slice, uint64_t offset, size_t size, bool* stop) {
			if (s.calls < MAX_SLICES) {
				s.archive[s.calls] = memcmp(slice, "!<arch>\n", 8) == 0;
				s.cputype[s.calls] = s.archive[s.calls] ? 0 : slice->cputype;
				s.offset[s.calls] = offset;
				s.size[s.calls] = size;
			}
			if (++s.calls == stop_after)
				*stop = true;
		};
	int rc;

	if (by_fd) {
		int fd = open(path, O_RDONLY);
		rc = fd < 0 ? errno : macho_for_each_slice_in_fd(fd, cb);
		if (fd >= 0)
			close(fd);
	} else {
		rc = macho_for_each_slice(path, cb);
	}
	*seen = s;
	return rc;
}

// Runs macho_best_slice or macho_best_slice_in_fd; *calls counts the callbacks.
static int best(const char* path, bool by_fd, int* calls, cpu_type_t* cputype, uint64_t* offset)
{
	__block int n = 0;
	__block cpu_type_t type = 0;
	__block uint64_t off = UINT64_MAX;
	void (^cb)(const struct mach_header*, uint64_t, size_t) =
		^(const struct mach_header* slice, uint64_t slice_offset, size_t size) {
			n++;
			type = slice->cputype;
			off = slice_offset;
		};
	int rc;

	if (by_fd) {
		int fd = open(path, O_RDONLY);
		rc = fd < 0 ? errno : macho_best_slice_in_fd(fd, cb);
		if (fd >= 0)
			close(fd);
	} else {
		rc = macho_best_slice(path, cb);
	}
	*calls = n;
	*cputype = type;
	*offset = off;
	return rc;
}

static void test_for_each_slice(bool by_fd)
{
	const struct slice native = { NATIVE_CPU, NATIVE_SUB, MH_EXECUTE, false };
	const struct slice foreign = { FOREIGN_CPU, FOREIGN_SUB, MH_EXECUTE, false };
	const struct slice native_lib = { NATIVE_CPU, NATIVE_SUB, 0, true };
	const struct slice foreign_lib = { FOREIGN_CPU, FOREIGN_SUB, 0, true };
	struct seen s;
	const char* path;

	// a thin Mach-O file: called once with the whole file
	path = write_thin("thin", &native);
	check(for_each(path, by_fd, 0, &s) == 0, "thin: returns 0");
	check(s.calls == 1 && s.cputype[0] == NATIVE_CPU && s.offset[0] == 0 && s.size[0] == SLICE_SIZE,
		"thin: one call with the whole file");

	// universal files: called once per slice, in header order
	for (int fat64 = 0; fat64 < 2; fat64++) {
		const struct slice slices[] = { foreign, native };
		path = write_fat("fat", fat64, slices, 2);
		check(for_each(path, by_fd, 0, &s) == 0, fat64 ? "fat64: returns 0" : "fat: returns 0");
		check(s.calls == 2 &&
			s.cputype[0] == FOREIGN_CPU && s.offset[0] == SLICE_ALIGN && s.size[0] == SLICE_SIZE &&
			s.cputype[1] == NATIVE_CPU && s.offset[1] == 2 * SLICE_ALIGN && s.size[1] == SLICE_SIZE,
			fat64 ? "fat64: each slice in header order" : "fat: each slice in header order");

		// *stop ends the iteration
		check(for_each(path, by_fd, 1, &s) == 0 && s.calls == 1 && s.cputype[0] == FOREIGN_CPU,
			fat64 ? "fat64: *stop = true ends the iteration" : "fat: *stop = true ends the iteration");
	}

	// a universal static library: called with each archive, which is not Mach-O
	{
		const struct slice slices[] = { foreign_lib, native_lib };
		path = write_fat("fat.a", false, slices, 2);
		__block int calls = 0, non_macho = 0;
		int rc;
		void (^cb)(const struct mach_header*, uint64_t, size_t, bool*) =
			^(const struct mach_header* slice, uint64_t offset, size_t size, bool* stop) {
				calls++;
				if (macho_arch_name_for_mach_header(slice) == NULL && memcmp(slice, "!<arch>\n", 8) == 0)
					non_macho++;
			};
		if (by_fd) {
			int fd = open(path, O_RDONLY);
			rc = macho_for_each_slice_in_fd(fd, cb);
			close(fd);
		} else {
			rc = macho_for_each_slice(path, cb);
		}
		check(rc == 0 && calls == 2 && non_macho == 2,
			"universal static library: called with each archive, which has no Mach-O arch name");
	}

	// NULL callback: the return value says whether the file is Mach-O or universal
	path = write_thin("thin", &native);
	if (by_fd) {
		int fd = open(path, O_RDONLY);
		check(macho_for_each_slice_in_fd(fd, NULL) == 0, "NULL callback, Mach-O: returns 0");
		close(fd);
	} else {
		check(macho_for_each_slice(path, NULL) == 0, "NULL callback, Mach-O: returns 0");
	}

	// not Mach-O
	static const char text[] = "#!/bin/sh\necho this is not a Mach-O file\n";
	path = write_file("text", text, sizeof(text) - 1);
	check(for_each(path, by_fd, 0, &s) == EFTYPE && s.calls == 0, "text file: EFTYPE, no call");
	path = write_file("empty", "", 0);
	check(for_each(path, by_fd, 0, &s) == EFTYPE && s.calls == 0, "empty file: EFTYPE, no call");

	// malformed Mach-O: load commands past the end of the file
	{
		uint8_t buf[sizeof(struct mach_header_64) + 16];
		struct mach_header_64* mh = (struct mach_header_64*) buf;
		memset(buf, 0, sizeof(buf));
		mh->magic = MH_MAGIC_64;
		mh->cputype = NATIVE_CPU;
		mh->cpusubtype = NATIVE_SUB;
		mh->filetype = MH_EXECUTE;
		mh->ncmds = 1;
		mh->sizeofcmds = 0x1000;
		path = write_file("truncated", buf, sizeof(buf));
		check(for_each(path, by_fd, 0, &s) == EBADMACHO && s.calls == 0,
			"load commands past the end of the file: EBADMACHO, no call");
	}

	// malformed universal file: a slice past the end of the file
	{
		const struct slice slices[] = { native, foreign };
		const char* full = write_fat("fat-full", false, slices, 2);
		uint8_t buf[SLICE_ALIGN * 2];
		int fd = open(full, O_RDONLY);
		check(read(fd, buf, sizeof(buf)) == sizeof(buf), "read fat-full");
		close(fd);
		path = write_file("fat-truncated", buf, sizeof(buf));
		check(for_each(path, by_fd, 0, &s) == EBADMACHO && s.calls == 0,
			"universal slice past the end of the file: EBADMACHO, no call");
	}

	if (by_fd) {
		// a closed descriptor: the block is never called
		int fd = open(write_thin("thin", &native), O_RDONLY);
		__block int calls = 0;
		close(fd);
		int rc = macho_for_each_slice_in_fd(fd, ^(const struct mach_header* slice, uint64_t offset, size_t size, bool* stop) {
			calls++;
		});
		check(rc != 0 && calls == 0, "closed descriptor: an error, no call");
	} else {
		char missing[PATH_MAX];
		snprintf(missing, sizeof(missing), "%s/missing", g_dir);
		check(for_each(missing, false, 0, &s) == ENOENT && s.calls == 0, "missing path: ENOENT, no call");

		if (geteuid() != 0) {
			path = write_thin("unreadable", &native);
			chmod(path, 0);
			check(for_each(path, false, 0, &s) == EACCES && s.calls == 0, "unreadable path: EACCES, no call");
		}
	}
}

static void test_best_slice(bool by_fd)
{
	const struct slice native = { NATIVE_CPU, NATIVE_SUB, MH_EXECUTE, false };
	const struct slice foreign = { FOREIGN_CPU, FOREIGN_SUB, MH_EXECUTE, false };
	const struct slice native_dylib = { NATIVE_CPU, NATIVE_SUB, MH_DYLIB, false };
	const struct slice foreign_dylib = { FOREIGN_CPU, FOREIGN_SUB, MH_DYLIB, false };
	const struct slice ppc = { CPU_TYPE_POWERPC, CPU_SUBTYPE_POWERPC_ALL, MH_EXECUTE, false };
	const char* path;
	int calls;
	cpu_type_t type;
	uint64_t offset;

	// thin, this process's architecture: called once with the file
	path = write_thin("thin", &native);
	check(best(path, by_fd, &calls, &type, &offset) == 0 && calls == 1 && type == NATIVE_CPU && offset == 0,
		"best, thin native executable: called once with the file");

	// thin, another architecture: not loadable
	path = write_thin("thin-foreign", &foreign_dylib);
	check(best(path, by_fd, &calls, &type, &offset) == EBADARCH && calls == 0,
		"best, thin dylib of another architecture: EBADARCH, no call");

	// universal: the loadable slice, wherever it is in the file
	for (int fat64 = 0; fat64 < 2; fat64++) {
		const struct slice exe_first[] = { native, foreign };
		const struct slice exe_last[] = { foreign, native };
		const struct slice dylibs[] = { foreign_dylib, native_dylib };

		path = write_fat("fat", fat64, exe_first, 2);
		check(best(path, by_fd, &calls, &type, &offset) == 0 && calls == 1 && type == NATIVE_CPU && offset == SLICE_ALIGN,
			"best, universal executable, native slice first");
		path = write_fat("fat", fat64, exe_last, 2);
		check(best(path, by_fd, &calls, &type, &offset) == 0 && calls == 1 && type == NATIVE_CPU && offset == 2 * SLICE_ALIGN,
			"best, universal executable, native slice last");
		path = write_fat("fat", fat64, dylibs, 2);
		check(best(path, by_fd, &calls, &type, &offset) == 0 && calls == 1 && type == NATIVE_CPU && offset == 2 * SLICE_ALIGN,
			"best, universal dylib");
	}

	// universal without a loadable slice
	{
		const struct slice slices[] = { ppc, foreign_dylib };
		path = write_fat("fat-foreign", false, slices, 2);
		check(best(path, by_fd, &calls, &type, &offset) == EBADARCH && calls == 0,
			"best, universal without a loadable slice: EBADARCH, no call");
	}

	// NULL callback: the return value says whether there is a loadable slice
	path = write_thin("thin", &native);
	if (by_fd) {
		int fd = open(path, O_RDONLY);
		check(macho_best_slice_in_fd(fd, NULL) == 0, "best, NULL callback: returns 0");
		close(fd);
	} else {
		check(macho_best_slice(path, NULL) == 0, "best, NULL callback: returns 0");
	}

	static const char text[] = "not a Mach-O file\n";
	path = write_file("text", text, sizeof(text) - 1);
	check(best(path, by_fd, &calls, &type, &offset) == EFTYPE && calls == 0, "best, text file: EFTYPE, no call");

	if (!by_fd) {
		char missing[PATH_MAX];
		snprintf(missing, sizeof(missing), "%s/missing", g_dir);
		check(best(missing, false, &calls, &type, &offset) == ENOENT && calls == 0, "best, missing path: ENOENT, no call");

		// this test program itself
		char self[PATH_MAX];
		uint32_t len = sizeof(self);
		check(_NSGetExecutablePath(self, &len) == 0, "_NSGetExecutablePath");
		check(best(self, false, &calls, &type, &offset) == 0 && calls == 1 &&
			type == ((const struct mach_header*) _dyld_get_image_header(0))->cputype,
			"best, this executable: the running architecture");
	}
}

int main(void)
{
	const char* tmp = getenv("TMPDIR");
	snprintf(g_dir, sizeof(g_dir), "%s/macho_slices.XXXXXX", tmp ? tmp : "/tmp");
	if (mkdtemp(g_dir) == NULL) {
		perror("mkdtemp");
		return 2;
	}

	for (int by_fd = 0; by_fd < 2; by_fd++) {
		g_mode = by_fd ? "_in_fd" : "path";
		test_for_each_slice(by_fd);
		test_best_slice(by_fd);
	}

	for (int i = 0; i < g_name_count; i++) {
		char path[PATH_MAX];
		snprintf(path, sizeof(path), "%s/%s", g_dir, g_names[i]);
		unlink(path);
	}
	rmdir(g_dir);

	if (g_failures == 0)
		printf("PASS\n");
	return g_failures ? 1 : 0;
}
