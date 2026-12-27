/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * dpdk-hostd: keeps one dpdk-hostif running for each network card that the
 * PCIPass extension holds, so that macOS shares the card.
 *
 * It watches the I/O Registry. A card that appears gets a worker process of
 * its own, with a runtime directory of its own (--file-prefix), so that one
 * card going away takes nothing else with it. A worker that ends while its
 * card is there is started again, more and more slowly if it keeps ending.
 * A card that is unplugged has its worker stopped, and comes back like a
 * new one. What it does is written to a status file for whoever shows it.
 *
 * Each card has a mode, from the settings:
 *   share        macOS and DPDK both use it: the worker runs, and other DPDK
 *                processes attach to it as secondary ones (the default)
 *   macos        macOS alone: the worker runs and lets no other process attach
 *   passthrough  DPDK alone: nothing is done to the card
 *   disabled     nobody: this program holds the card and does nothing with it
 *
 * Only the workers initialize EAL.
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <inttypes.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <dispatch/dispatch.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>

#include <rte_ether.h>

#include "pci_registry.h"
#include "pcipass_abi.h"
#include "pcipass_serial.h"

#define PCIPASS_NAME "PCIPass"
#define MAX_CARDS 16
#define MAX_ARGS 64
#define MAX_APPS 15
#define BACKOFF_MAX 30
#define LONG_RUN 60 /* a worker that lived this long has not "kept ending" */

extern char **environ;

enum state { ABSENT, WAITING, WORKER_RUNNING, STOPPING, PASS, HELD, FAILED, ASLEEP };
static const char * const state_name[] = { "unplugged", "starting", "running", "stopping",
	"pass through", "disabled", "failed", "asleep" };
enum mode { SHARE, PASSTHROUGH, MACOS, DISABLED };
static const char * const mode_name[] = { "share", "passthrough", "macos", "disabled" };

struct settings {
	enum mode mode;
	int lcore;
	unsigned int nb_apps;
	char app_mac[MAX_APPS][RTE_ETHER_ADDR_FMT_SIZE];
};

struct card {
	char key[32];           /* what its settings go by: its serial number if it has one */
	char name[32];          /* as DPDK names it now, or as -t does */
	uint64_t entry;         /* the extension's service it was last seen as */
	char extra[256];        /* -t: EAL arguments in place of the card's address */
	bool test;
	bool present;
	enum state state;
	pid_t pid;
	time_t started;
	unsigned int restarts, backoff;
	io_connect_t held;      /* disabled: the card, opened so that no one else has it */
	struct settings config;
	struct settings running; /* arguments of the current worker */
};

static struct card cards[MAX_CARDS];
static unsigned int nb_cards;
static char worker_path[1024], run_dir[512], config_path[512];
static dispatch_queue_t queue; /* everything happens on it */
static bool leaving;
/*
 * The system sleeps, or is about to: a card without power is not touched, so
 * no worker runs and none is started. The system is let go to sleep when the
 * last worker has ended.
 */
static bool asleep;
static io_connect_t power_root;
static long power_pending;
static bool power_waiting;

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *fmt, ...)
{
	char when[32];
	time_t now = time(NULL);
	va_list ap;

	strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", localtime(&now));
	printf("%s ", when);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
}

static void
status_write(void)
{
	char path[600], tmp[620];
	unsigned int i, j;
	bool failed;
	FILE *f;

	snprintf(path, sizeof(path), "%s/status.json", run_dir);
	snprintf(tmp, sizeof(tmp), "%s.new", path);
	f = fopen(tmp, "w");
	if (f == NULL) {
		say("cannot open %s: %s", tmp, strerror(errno));
		return;
	}
	fprintf(f, "{\n  \"updated\": %ld,\n  \"cards\": [", (long)time(NULL));
	for (i = 0; i < nb_cards; i++) {
		const struct card *c = &cards[i];
		bool running = c->state == WORKER_RUNNING;
		const struct settings *s = running ? &c->running : &c->config;

		fprintf(f, "%s\n    { \"name\": \"%s\", \"id\": \"%s\", \"state\": \"%s\", \"pid\": %d, ",
			i != 0 ? "," : "", c->name, c->key, state_name[c->state], running ? c->pid : 0);
		fprintf(f, "\"mode\": \"%s\", \"restarts\": %u, \"lcore\": %d, ",
			mode_name[s->mode], c->restarts, s->lcore);
		fprintf(f, "\"file_prefix\": \"hostif-%s\", \"app_macs\": [", c->name);
		for (j = 0; s->mode == SHARE && j < s->nb_apps; j++)
			fprintf(f, "%s\"%s\"", j != 0 ? ", " : "", s->app_mac[j]);
		fprintf(f, "] }");
	}
	fprintf(f, "\n  ]\n}\n");
	failed = ferror(f) != 0;
	if (fclose(f) != 0 || failed || rename(tmp, path) != 0) {
		unlink(tmp);
		say("cannot update %s", path);
	}
}

static int
cpu_count(void)
{
	int ncpu;
	size_t len = sizeof(ncpu);

	if (sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0) != 0 || ncpu < 1)
		return 1;
	return ncpu;
}

static int
default_lcore(unsigned int index, int ncpu)
{
	/* From the last processor down, one each, unless the settings say which. */
	return ncpu - 1 - (int)(index % (unsigned int)ncpu);
}

/*
 * A card by what its settings go by. Until it is seen, that is also all
 * there is to call it.
 */
static struct card *
card_find(const char *key, bool make)
{
	struct card *c;
	unsigned int i;

	if (key[0] == '\0' || strlen(key) >= sizeof(c->key))
		return NULL;
	for (i = 0; key[i] != '\0'; i++)
		if (!isalnum((unsigned char)key[i]) && strchr(":._-", key[i]) == NULL)
			return NULL;
	for (i = 0; i < nb_cards; i++)
		if (strcmp(cards[i].key, key) == 0)
			return &cards[i];
	if (!make || nb_cards == MAX_CARDS)
		return NULL;
	c = &cards[nb_cards];
	memset(c, 0, sizeof(*c));
	strlcpy(c->key, key, sizeof(c->key));
	strlcpy(c->name, key, sizeof(c->name));
	c->config.lcore = default_lcore(nb_cards, cpu_count());
	c->config.mode = SHARE;
	c->state = ABSENT;
	nb_cards++;
	return c;
}

static bool
setting_string(CFTypeRef value, char *buf, size_t size)
{
	/* Do not accept a valid prefix followed by an embedded NUL. */
	return CFGetTypeID(value) == CFStringGetTypeID() &&
		CFStringGetCString(value, buf, (CFIndex)size, kCFStringEncodingASCII) &&
		strlen(buf) == (size_t)CFStringGetLength(value);
}

static bool
parse_settings(CFDictionaryRef dict, struct settings *s, int ncpu)
{
	CFTypeRef v = CFDictionaryGetValue(dict, CFSTR("Mode"));
	unsigned int i;

	if (v != NULL) {
		char word[16];

		if (!setting_string(v, word, sizeof(word)))
			return false;
		for (i = 0; i < RTE_DIM(mode_name); i++)
			if (strcmp(word, mode_name[i]) == 0)
				break;
		if (i == RTE_DIM(mode_name))
			return false;
		s->mode = (enum mode)i;
	}
	v = CFDictionaryGetValue(dict, CFSTR("Lcore"));
	if (v != NULL) {
		int64_t lcore;

		if (CFGetTypeID(v) != CFNumberGetTypeID() || CFNumberIsFloatType(v) ||
				!CFNumberGetValue(v, kCFNumberSInt64Type, &lcore) ||
				lcore < 0 || lcore >= ncpu)
			return false;
		s->lcore = (int)lcore;
	}
	v = CFDictionaryGetValue(dict, CFSTR("AppMACs"));
	if (v == NULL)
		return true;
	if (CFGetTypeID(v) != CFArrayGetTypeID() || CFArrayGetCount(v) > MAX_APPS)
		return false;
	s->nb_apps = (unsigned int)CFArrayGetCount(v);
	for (i = 0; i < s->nb_apps; i++) {
		CFTypeRef mac = CFArrayGetValueAtIndex(v, i);
		struct rte_ether_addr addr;
		char text[RTE_ETHER_ADDR_FMT_SIZE];
		unsigned int j;

		if (!setting_string(mac, text, sizeof(text)) ||
				rte_ether_unformat_addr(text, &addr) != 0 ||
				!rte_is_valid_assigned_ether_addr(&addr))
			return false;
		rte_ether_format_addr(s->app_mac[i], sizeof(s->app_mac[i]), &addr);
		for (j = 0; j < i; j++)
			if (strcmp(s->app_mac[j], s->app_mac[i]) == 0)
				return false;
	}
	return true;
}

/* Commit the whole list together: skipping a bad MAC would renumber later queues. */
static bool
config_apply(CFDictionaryRef root)
{
	struct settings next[MAX_CARDS] = { 0 };
	const void *keys[MAX_CARDS], *values[MAX_CARDS];
	unsigned int i, old_count = nb_cards;
	int ncpu = cpu_count();
	CFDictionaryRef devices = CFDictionaryGetValue(root, CFSTR("Cards"));
	CFIndex k, n = 0;

	for (i = 0; i < MAX_CARDS; i++) {
		next[i].mode = SHARE;
		next[i].lcore = default_lcore(i, ncpu);
	}
	if (devices != NULL) {
		if (CFGetTypeID(devices) != CFDictionaryGetTypeID())
			return false;
		n = CFDictionaryGetCount(devices);
		if (n > MAX_CARDS)
			return false;
		CFDictionaryGetKeysAndValues(devices, keys, values);
	}
	for (k = 0; k < n; k++) {
		char name[32];
		struct card *c;

		if (!setting_string(keys[k], name, sizeof(name)) ||
				CFGetTypeID(values[k]) != CFDictionaryGetTypeID())
			goto invalid;
		c = card_find(name, true);
		if (c == NULL || !parse_settings(values[k], &next[c - cards], ncpu))
			goto invalid;
	}
	for (i = 0; i < nb_cards; i++)
		cards[i].config = next[i];
	return true;

invalid:
	nb_cards = old_count;
	return false;
}

static bool
config_read(void)
{
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)config_path,
		(CFIndex)strlen(config_path), false);
	CFReadStreamRef stream = url != NULL ? CFReadStreamCreateWithFile(NULL, url) : NULL;
	CFDictionaryRef root = NULL;
	bool valid;

	if (stream != NULL && CFReadStreamOpen(stream)) {
		root = CFPropertyListCreateWithStream(NULL, stream, 0, kCFPropertyListImmutable, NULL, NULL);
		CFReadStreamClose(stream);
	}
	if (stream != NULL)
		CFRelease(stream);
	if (url != NULL)
		CFRelease(url);
	valid = root != NULL && CFGetTypeID(root) == CFDictionaryGetTypeID() && config_apply(root);
	if (root != NULL)
		CFRelease(root);
	if (!valid)
		say("cannot load settings from %s", config_path);
	return valid;
}

static void card_look(struct card *c);
static void power_allow(bool late);

static void
worker_exited(struct card *c, int status)
{
	time_t lived = time(NULL) - c->started;

	if (WIFEXITED(status))
		say("%s: worker %d ended with %d after %ld s", c->name, c->pid, WEXITSTATUS(status), (long)lived);
	else
		say("%s: worker %d ended by signal %d after %ld s", c->name, c->pid,
			WIFSIGNALED(status) ? WTERMSIG(status) : 0, (long)lived);
	c->pid = 0;
	/* Stopped by this program, or after a good while: not one that keeps ending. */
	if (lived >= LONG_RUN || c->state == STOPPING)
		c->backoff = 0;
	c->state = WAITING;
	if (!c->present || (c->config.mode != SHARE && c->config.mode != MACOS) || leaving ||
			asleep) {
		card_look(c);
		power_allow(false);
	} else {
		unsigned int wait = c->backoff;

		c->backoff = c->backoff == 0 ? 1 : (c->backoff * 2 < BACKOFF_MAX ? c->backoff * 2 : BACKOFF_MAX);
		c->restarts++;
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)wait * NSEC_PER_SEC), queue, ^{
			card_look(c);
		});
	}
	status_write();
}

static void
worker_start(struct card *c)
{
	const char *argv[MAX_ARGS];
	char prefix[64], lcore[16], log[600], extra[256], *word, *save = NULL;
	posix_spawn_file_actions_t actions;
	posix_spawnattr_t attr;
	sigset_t none, all;
	unsigned int n = 0, i;
	pid_t pid;

	word = NULL;
	int ret;

	snprintf(prefix, sizeof(prefix), "--file-prefix=hostif-%s", c->name);
	snprintf(lcore, sizeof(lcore), "%d", c->config.lcore);
	snprintf(log, sizeof(log), "%s/%s.log", run_dir, c->name);
	argv[n++] = worker_path;
	argv[n++] = "-l";
	argv[n++] = lcore;
	argv[n++] = prefix;
	/* macOS alone: nothing left for a secondary process to attach to. */
	if (c->config.mode == MACOS)
		argv[n++] = "--no-shconf";
	if (c->test) {
		strlcpy(extra, c->extra, sizeof(extra));
		/* Up to a "--" these are for the EAL, after it for the worker itself. */
		for (word = strtok_r(extra, " ", &save); word != NULL && n < MAX_ARGS - 2 * MAX_APPS - 8;
				word = strtok_r(NULL, " ", &save)) {
			if (strcmp(word, "--") == 0) {
				word = strtok_r(NULL, " ", &save);
				break;
			}
			argv[n++] = word;
		}
	} else {
		argv[n++] = "-a";
		argv[n++] = c->name;
	}
	argv[n++] = "--";
	argv[n++] = "--supervised";
	for (; c->test && word != NULL && n < MAX_ARGS - 2 * MAX_APPS - 2;
			word = strtok_r(NULL, " ", &save))
		argv[n++] = word;
	for (i = 0; c->config.mode == SHARE && i < c->config.nb_apps; i++) {
		argv[n++] = "--app-mac";
		argv[n++] = c->config.app_mac[i];
	}
	argv[n] = NULL;
	posix_spawn_file_actions_init(&actions);
	posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
	posix_spawn_file_actions_addopen(&actions, 1, log, O_WRONLY | O_CREAT | O_APPEND, 0644);
	posix_spawn_file_actions_adddup2(&actions, 1, 2);
	/*
	 * This runs on a thread of the system's that has signals blocked, and
	 * this program ignores those it handles: the worker must get neither.
	 */
	sigemptyset(&none);
	sigfillset(&all);
	posix_spawnattr_init(&attr);
	posix_spawnattr_setsigmask(&attr, &none);
	posix_spawnattr_setsigdefault(&attr, &all);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
	ret = posix_spawn(&pid, worker_path, &actions, &attr, (char * const *)(uintptr_t)argv, environ);
	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&actions);
	if (ret != 0) {
		say("%s: cannot start %s: %s", c->name, worker_path, strerror(ret));
		c->state = FAILED;
		status_write();
		return;
	}
	c->pid = pid;
	c->started = time(NULL);
	c->running = c->config;
	c->state = WORKER_RUNNING;
	say("%s: worker %d started on processor %d%s", c->name, pid, c->running.lcore,
		c->running.mode == MACOS ? ", for macOS alone" : "");
	dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC, (uintptr_t)pid,
		DISPATCH_PROC_EXIT, queue);
	dispatch_source_set_event_handler(source, ^{
		int status = 0;

		if (waitpid(pid, &status, WNOHANG) == pid) {
			dispatch_source_cancel(source);
			dispatch_release(source);
			if (c->pid == pid)
				worker_exited(c, status);
		}
	});
	dispatch_resume(source);
	status_write();
}

static void
worker_stop(struct card *c)
{
	pid_t pid = c->pid;

	if (pid == 0)
		return;
	c->state = STOPPING;
	kill(pid, SIGTERM);
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), queue, ^{
		if (c->pid == pid) {
			say("%s: worker %d does not end: killed", c->name, pid);
			kill(pid, SIGKILL);
		}
	});
	status_write();
}

/* The DPDK name of the card under an extension's service. */
static bool
service_card(io_service_t service, char *name, size_t len)
{
	io_registry_entry_t parent = IO_OBJECT_NULL;
	struct rte_pci_addr addr;
	bool found = false;

	if (IORegistryEntryGetParentEntry(service, kIOServicePlane, &parent) != KERN_SUCCESS)
		return false;
	if (registry_address(parent, &addr)) {
		snprintf(name, len, "%04x:%02x:%02x.%x", addr.domain, addr.bus, addr.devid, addr.function);
		found = true;
	}
	IOObjectRelease(parent);
	return found;
}

/*
 * The card under an extension's service. Its settings go by its serial
 * number, which is read once for each time the card is plugged in; settings
 * written for its address, or a card without a number, go by the address.
 */
static struct card *
service_find(io_service_t service)
{
	char name[32], key[32];
	uint64_t entry = 0, serial;
	struct card *c;
	unsigned int i;

	if (!service_card(service, name, sizeof(name)) ||
			IORegistryEntryGetRegistryEntryID(service, &entry) != KERN_SUCCESS)
		return NULL;
	for (i = 0; i < nb_cards; i++)
		if (cards[i].present && cards[i].entry == entry)
			return &cards[i];
	c = card_find(name, false);
	if (c == NULL || c->test) {
		if (pcipass_serial(service, &serial))
			snprintf(key, sizeof(key), "sn-%016" PRIx64, serial);
		else
			strlcpy(key, name, sizeof(key));
		c = card_find(key, true);
	}
	if (c == NULL || c->test)
		return NULL;
	if (strcmp(c->name, name) != 0 && c->pid == 0)
		say("%s: is %s", c->key, name);
	strlcpy(c->name, name, sizeof(c->name));
	c->entry = entry;
	return c;
}

/* A connection to the extension's service on a card. */
static kern_return_t
card_open(const struct card *c, uint32_t type, io_connect_t *conn)
{
	io_iterator_t all = IO_OBJECT_NULL;
	io_service_t service;
	kern_return_t ret = kIOReturnNotFound;
	char name[32];

	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceNameMatching(PCIPASS_NAME),
			&all) != KERN_SUCCESS)
		return ret;
	while ((service = IOIteratorNext(all)) != IO_OBJECT_NULL) {
		if (ret == kIOReturnNotFound && service_card(service, name, sizeof(name)) &&
				strcmp(name, c->name) == 0)
			ret = IOServiceOpen(service, mach_task_self(), type, conn);
		IOObjectRelease(service);
	}
	IOObjectRelease(all);
	return ret;
}

static void
card_unhold(struct card *c)
{
	if (c->held != IO_OBJECT_NULL) {
		IOServiceClose(c->held);
		c->held = IO_OBJECT_NULL;
		say("%s: no longer held", c->name);
	}
}

/* Disabled: this program is the one process that has the card, and does nothing with it. */
static void
card_hold(struct card *c)
{
	kern_return_t ret;

	if (c->held != IO_OBJECT_NULL) {
		c->state = HELD;
		return;
	}
	ret = card_open(c, PCIPASS_OPEN_OWNER, &c->held);
	if (ret != kIOReturnSuccess) {
		c->held = IO_OBJECT_NULL;
		if (c->state != FAILED)
			say("%s: cannot hold the card: 0x%x%s", c->name, ret,
				ret == kIOReturnExclusiveAccess ? " (a process is using it)" : "");
		c->state = FAILED;
		return;
	}
	say("%s: held, for nobody to use", c->name);
	c->state = HELD;
}

static bool
worker_changed(const struct card *c)
{
	const struct settings *old = &c->running, *next = &c->config;

	if (old->mode != next->mode || old->lcore != next->lcore)
		return true;
	if (next->mode != SHARE)
		return false;
	return old->nb_apps != next->nb_apps || memcmp(old->app_mac, next->app_mac,
			next->nb_apps * sizeof(next->app_mac[0])) != 0;
}

/* Make what runs match what should. */
static void
card_look(struct card *c)
{
	bool want = c->present && !leaving && !asleep &&
		(c->config.mode == SHARE || c->config.mode == MACOS);

	if (want && c->pid == 0) {
		card_unhold(c);
		worker_start(c);
		return;
	}
	if (c->pid != 0) {
		if ((!want || worker_changed(c)) && c->state != STOPPING)
			worker_stop(c);
		return; /* the rest when the worker has ended */
	}
	if (!c->present) {
		card_unhold(c);
		c->state = ABSENT;
	} else if (asleep) {
		/* The extension ends every connection before the power goes. */
		card_unhold(c);
		c->state = ASLEEP;
	} else if (c->config.mode == DISABLED) {
		card_hold(c);
	} else {
		card_unhold(c);
		c->state = PASS;
	}
	status_write();
}

/* Which cards the extension holds now: asked again at every change, small as the list is. */
static void
cards_scan(void *refcon __attribute__((unused)), io_iterator_t iterator)
{
	io_iterator_t all = IO_OBJECT_NULL;
	io_service_t service;
	bool seen[MAX_CARDS] = { false };
	unsigned int i;

	/* The notice is armed again only when its iterator has been emptied. */
	while (iterator != IO_OBJECT_NULL && (service = IOIteratorNext(iterator)) != IO_OBJECT_NULL)
		IOObjectRelease(service);
	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceNameMatching(PCIPASS_NAME),
			&all) == KERN_SUCCESS) {
		while ((service = IOIteratorNext(all)) != IO_OBJECT_NULL) {
			struct card *c = service_find(service);

			if (c != NULL)
				seen[c - cards] = true;
			IOObjectRelease(service);
		}
		IOObjectRelease(all);
	} else {
		say("cannot enumerate PCIPass services, keeping current workers");
		return;
	}
	for (i = 0; i < nb_cards; i++) {
		struct card *c = &cards[i];
		bool now = c->test || seen[i];

		if (now != c->present) {
			say("%s: %s", c->name, now ? "there" : "unplugged");
			c->present = now;
			c->backoff = 0;
			if (!now && c->held != IO_OBJECT_NULL) {
				IOServiceClose(c->held);
				c->held = IO_OBJECT_NULL;
			}
		}
		card_look(c);
	}
	status_write();
}

/* Answer the system once no worker is left, or when it has waited long enough. */
static void
power_allow(bool late)
{
	unsigned int i, running = 0;

	if (!power_waiting)
		return;
	for (i = 0; i < nb_cards; i++)
		running += cards[i].pid != 0;
	if (running != 0 && !late)
		return;
	if (running != 0)
		say("%u workers still there: the system sleeps all the same", running);
	power_waiting = false;
	IOAllowPowerChange(power_root, power_pending);
}

static void
power_changed(void *refcon __attribute__((unused)), io_service_t service __attribute__((unused)),
	uint32_t type, void *argument)
{
	unsigned int i;

	switch (type) {
	case kIOMessageCanSystemSleep:
		IOAllowPowerChange(power_root, (long)argument);
		break;
	case kIOMessageSystemWillSleep:
		say("the system sleeps: workers stop");
		asleep = true;
		power_pending = (long)argument;
		power_waiting = true;
		for (i = 0; i < nb_cards; i++)
			card_look(&cards[i]);
		status_write();
		power_allow(false);
		/* A worker that does not end is killed after 3 s. */
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), queue, ^{
			if (power_pending == (long)argument)
				power_allow(true);
		});
		break;
	case kIOMessageSystemWillNotSleep:
	case kIOMessageSystemHasPoweredOn:
		if (!asleep)
			break;
		say("the system is awake");
		asleep = false;
		power_waiting = false;
		/* A card can take a moment to be back, or come back as a new one. */
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), queue, ^{
			if (!asleep)
				cards_scan(NULL, IO_OBJECT_NULL);
		});
		break;
	}
}

static void
usage(void)
{
	printf("dpdk-hostd [-w <dpdk-hostif>] [-d <directory>] [-c <settings.plist>] [-t <name>=<EAL arguments>]...\n"
		"  -w  the worker program (default: dpdk-hostif next to this one)\n"
		"  -d  where the status file and the workers' logs go\n"
		"      (default: /var/run/dpdk-host for root, else $TMPDIR/dpdk-host)\n"
		"  -c  the settings (default: /Library/Preferences/org.dpdkhost.plist)\n"
		"  -t  for tests: a card that is always there, started with these EAL\n"
		"      arguments in place of its address\n");
}

int
main(int argc, char **argv)
{
	IONotificationPortRef port;
	io_iterator_t appeared = IO_OBJECT_NULL, went = IO_OBJECT_NULL;
	const char *tmp = getenv("TMPDIR");
	char self[1024];
	int opt, sig;

	strlcpy(self, argv[0], sizeof(self));
	snprintf(worker_path, sizeof(worker_path), "%s/dpdk-hostif", dirname(self));
	if (getuid() == 0)
		strlcpy(run_dir, "/var/run/dpdk-host", sizeof(run_dir));
	else
		snprintf(run_dir, sizeof(run_dir), "%s/dpdk-host", tmp != NULL ? tmp : "/tmp");
	strlcpy(config_path, "/Library/Preferences/org.dpdkhost.plist", sizeof(config_path));
	while ((opt = getopt(argc, argv, "w:d:c:t:h")) != -1) {
		struct card *c;
		char *eq;

		switch (opt) {
		case 'w':
			strlcpy(worker_path, optarg, sizeof(worker_path));
			break;
		case 'd':
			strlcpy(run_dir, optarg, sizeof(run_dir));
			break;
		case 'c':
			strlcpy(config_path, optarg, sizeof(config_path));
			break;
		case 't':
			eq = strchr(optarg, '=');
			if (eq == NULL) {
				usage();
				return 2;
			}
			*eq = '\0';
			c = card_find(optarg, true);
			if (c == NULL)
				return 2;
			c->test = true;
			strlcpy(c->extra, eq + 1, sizeof(c->extra));
			break;
		default:
			usage();
			return opt == 'h' ? 0 : 2;
		}
	}
	mkdir(run_dir, 0755);
	queue = dispatch_queue_create("org.dpdkhost.hostd", DISPATCH_QUEUE_SERIAL);
	if ((access(config_path, F_OK) == 0 || errno != ENOENT) && !config_read())
		return 1;

	port = IONotificationPortCreate(kIOMainPortDefault);
	IONotificationPortSetDispatchQueue(port, queue);
	IOServiceAddMatchingNotification(port, kIOFirstMatchNotification,
		IOServiceNameMatching(PCIPASS_NAME), cards_scan, NULL, &appeared);
	IOServiceAddMatchingNotification(port, kIOTerminatedNotification,
		IOServiceNameMatching(PCIPASS_NAME), cards_scan, NULL, &went);
	dispatch_sync(queue, ^{
		cards_scan(NULL, appeared);
		cards_scan(NULL, went);
	});
	{
		IONotificationPortRef power_port = NULL;
		static io_object_t notifier;

		power_root = IORegisterForSystemPower(NULL, &power_port, power_changed, &notifier);
		if (power_root != IO_OBJECT_NULL)
			IONotificationPortSetDispatchQueue(power_port, queue);
		else
			say("system sleep will not be told: workers run through it");
	}
	say("watching, worker %s, status in %s", worker_path, run_dir);

	/* Signals are taken here, one at a time, and acted on where all else is. */
	for (sig = 0; sig < 3; sig++) {
		static const int which[] = { SIGTERM, SIGINT, SIGHUP };
		int signo = which[sig];
		dispatch_source_t source;

		signal(signo, SIG_IGN);
		source = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)signo, 0, queue);
		dispatch_source_set_event_handler(source, ^{
			unsigned int i, running = 0;

			if (signo == SIGHUP) {
				say("reading the settings again");
				if (config_read())
					cards_scan(NULL, IO_OBJECT_NULL);
				return;
			}
			leaving = true;
			for (i = 0; i < nb_cards; i++) {
				card_look(&cards[i]);
				running += cards[i].pid != 0;
			}
			say("leaving, %u workers to stop", running);
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC), queue, ^{
				status_write();
				exit(0);
			});
		});
		dispatch_resume(source);
	}
	dispatch_main();
}
