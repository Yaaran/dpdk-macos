/* SPDX-License-Identifier: BSD-3-Clause */
#include <os/log.h>
#include <DriverKit/IOLib.h>
#include <DriverKit/IOUserServer.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <DriverKit/IODMACommand.h>
#include <DriverKit/IOInterruptDispatchSource.h>
#include <DriverKit/IOTimerDispatchSource.h>
#include <DriverKit/IODispatchQueue.h>
#include <DriverKit/OSAction.h>
#include <DriverKit/OSData.h>
#include <PCIDriverKit/PCIDriverKit.h>

#include "PCIPass.h"
#include "PCIPassUserClient.h"
#include "pcipass_abi.h"

#define PCIPASS_MAX_CLIENTS 64
/* How often it is looked whether the processes are gone, and how long at most. */
#define POWER_TICK_NS 50000000ull
#define POWER_TICKS_MAX 60

#define LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "PCIPass: " fmt, ##__VA_ARGS__)

struct pcipass_dma {
	IOMemoryDescriptor *memory;
	IODMACommand *command;
};

struct PCIPass_IVars {
	IOPCIDevice *pci;
	bool open;
	IOUserClient *client;            /* the process that has the device */
	uint32_t nb_secondary;           /* processes that only look on */
	uint32_t reset_function;         /* how the resets at the last open went */
	uint32_t reset_hot;
	IOInterruptDispatchSource *intr;
	OSAction *intr_action;           /* ours, called by the interrupt source */
	OSAction *intr_notify;           /* the client's, completed at each interrupt */
	struct pcipass_dma dma[PCIPASS_DMA_SLOTS];
	IOUserClient *clients[PCIPASS_MAX_CLIENTS]; /* every connection, owner and secondary */
	bool asleep;                     /* the device has no power, or soon will not */
	bool power_wait;                 /* the system waits for the answer to power_flags */
	uint32_t power_flags;
	uint32_t power_ticks, power_quiet;
	IOTimerDispatchSource *power_timer;
	OSAction *power_action;
};

struct PCIPassUserClient_IVars {
	PCIPass *owner;
	uint32_t role;
};

bool
PCIPass::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(PCIPass_IVars, 1);
	return ivars != nullptr;
}

void
PCIPass::free()
{
	IOSafeDeleteNULL(ivars, PCIPass_IVars, 1);
	super::free();
}

kern_return_t
IMPL(PCIPass, Start)
{
	kern_return_t ret;
	uint16_t command = 0;
	uint32_t id = 0;

	ret = Start(provider, SUPERDISPATCH);
	if (ret != kIOReturnSuccess)
		return ret;
	ivars->pci = OSDynamicCast(IOPCIDevice, provider);
	if (ivars->pci == nullptr)
		return kIOReturnNoDevice;
	ivars->pci->retain();
	ret = ivars->pci->Open(this, 0);
	if (ret != kIOReturnSuccess) {
		LOG("open failed 0x%x", ret);
		return ret;
	}
	ivars->open = true;
	ivars->pci->ConfigurationRead32(kIOPCIConfigurationOffsetVendorID, &id);
	/* The device answers on its registers; it moves memory only while a process has it. */
	ivars->pci->ConfigurationRead16(kIOPCIConfigurationOffsetCommand, &command);
	command |= kIOPCICommandMemorySpace;
	command &= ~kIOPCICommandBusMaster;
	ivars->pci->ConfigurationWrite16(kIOPCIConfigurationOffsetCommand, command);
	LOG("holding device %04x:%04x", id & 0xffff, id >> 16);
	/* Without the timer the system is answered at once when it takes the power away. */
	IODispatchQueue *queue = nullptr;

	if (CopyDispatchQueue(kIOServiceDefaultQueueName, &queue) == kIOReturnSuccess) {
		if (IOTimerDispatchSource::Create(queue, &ivars->power_timer) != kIOReturnSuccess ||
				CreateActionPowerTimer(0, &ivars->power_action) != kIOReturnSuccess ||
				ivars->power_timer->SetHandler(ivars->power_action) != kIOReturnSuccess ||
				ivars->power_timer->SetEnable(true) != kIOReturnSuccess) {
			OSSafeReleaseNULL(ivars->power_action);
			OSSafeReleaseNULL(ivars->power_timer);
			LOG("no timer: processes are not waited for at sleep");
		}
		queue->release();
	}
	return RegisterService();
}

static void
pcipass_dma_release(struct pcipass_dma *d)
{
	if (d->command != nullptr) {
		d->command->CompleteDMA(kIODMACommandCompleteDMANoOptions);
		OSSafeReleaseNULL(d->command);
	}
	OSSafeReleaseNULL(d->memory);
}

static void
pcipass_bus_master(IOPCIDevice *pci, bool on)
{
	uint16_t command = 0;

	pci->ConfigurationRead16(kIOPCIConfigurationOffsetCommand, &command);
	if (on)
		command |= kIOPCICommandBusMaster;
	else
		command &= ~kIOPCICommandBusMaster;
	pci->ConfigurationWrite16(kIOPCIConfigurationOffsetCommand, command);
}

/*
 * A device that was given an address it cannot reach can stay stuck through
 * its own driver's reset: every process starts and ends with a reset of the
 * function, or of the link under it if the function has none.
 */
static void
pcipass_reset(IOPCIDevice *pci, PCIPass_IVars *iv)
{
	kern_return_t ret = pci->Reset(kIOPCIDeviceResetTypeFunctionReset, 0);

	iv->reset_function = (uint32_t)ret;
	iv->reset_hot = 0xffffffff;
	if (ret != kIOReturnSuccess) {
		kern_return_t hot = pci->Reset(kIOPCIDeviceResetTypeHotReset, 0);

		iv->reset_hot = (uint32_t)hot;
		LOG("function reset 0x%x, hot reset 0x%x", ret, hot);
	}
	/* The reset puts the saved configuration back: no bus master, as before. */
	pcipass_bus_master(pci, false);
}

void
PCIPass::InterruptsOff()
{
	if (ivars->intr != nullptr) {
		IOInterruptDispatchSource *source = ivars->intr;

		/* The source is let go of once it has stopped: a handler is not optional. */
		ivars->intr = nullptr;
		source->SetEnableWithCompletion(false, nullptr);
		source->Cancel(^{
			source->release();
		});
	}
	OSSafeReleaseNULL(ivars->intr_action);
	OSSafeReleaseNULL(ivars->intr_notify);
}

kern_return_t
PCIPass::ClientOpen(IOUserClient *client, uint32_t role)
{
	int at;

	if (ivars->pci == nullptr || !ivars->open)
		return kIOReturnNotOpen;
	/* No one comes between the notice of sleep and the wake. */
	if (ivars->asleep)
		return kIOReturnOffline;
	if (role != PCIPASS_OPEN_SECONDARY && role != PCIPASS_OPEN_OWNER)
		return kIOReturnBadArgument;
	for (at = 0; at < PCIPASS_MAX_CLIENTS && ivars->clients[at] != nullptr; at++)
		;
	if (at == PCIPASS_MAX_CLIENTS)
		return kIOReturnNoResources;
	if (role == PCIPASS_OPEN_SECONDARY) {
		/* Something to look at only while a process runs the device. */
		if (ivars->client == nullptr)
			return kIOReturnNotReady;
		ivars->clients[at] = client;
		ivars->nb_secondary++;
		LOG("a secondary process came, %u now", ivars->nb_secondary);
		return kIOReturnSuccess;
	}
	if (ivars->client != nullptr)
		return kIOReturnExclusiveAccess;
	ivars->clients[at] = client;
	ivars->client = client;
	pcipass_reset(ivars->pci, ivars);
	pcipass_bus_master(ivars->pci, true);
	LOG("a process has the device");
	return kIOReturnSuccess;
}

/* The process is gone, with or without saying so: the device must not touch its memory again. */
void
PCIPass::ClientClose(IOUserClient *client, uint32_t role)
{
	int i;

	for (i = 0; i < PCIPASS_MAX_CLIENTS; i++)
		if (ivars->clients[i] == client)
			ivars->clients[i] = nullptr;
	if (role == PCIPASS_OPEN_SECONDARY) {
		if (ivars->nb_secondary > 0)
			ivars->nb_secondary--;
		return;
	}
	if (ivars->client != client)
		return;
	/* Without power the device is not spoken to, and has forgotten all anyway. */
	if (ivars->pci != nullptr && ivars->open && !ivars->asleep)
		pcipass_bus_master(ivars->pci, false);
	InterruptsOff();
	/*
	 * No reset here: Reset() waits for the link, and a close can be the
	 * device going away. Bus master is off, and the next process resets.
	 * Secondary processes keep the registers mapped: with bus master off
	 * nothing they write makes the device touch memory.
	 */
	for (i = 0; i < PCIPASS_DMA_SLOTS; i++)
		pcipass_dma_release(&ivars->dma[i]);
	ivars->client = nullptr;
	LOG("the process let go of the device");
}

void
IMPL(PCIPass, InterruptOccurred)
{
	uint64_t data[1] = { count };

	(void)action; (void)time;
	if (ivars->client != nullptr && ivars->intr_notify != nullptr)
		ivars->client->AsyncCompletion(ivars->intr_notify, kIOReturnSuccess, data, 1);
}

kern_return_t
IMPL(PCIPass, Stop)
{
	int i;

	if (ivars->pci != nullptr && ivars->open && !ivars->asleep)
		pcipass_bus_master(ivars->pci, false);
	InterruptsOff();
	if (ivars->power_timer != nullptr) {
		IOTimerDispatchSource *timer = ivars->power_timer;

		ivars->power_timer = nullptr;
		timer->Cancel(^{
			timer->release();
		});
	}
	OSSafeReleaseNULL(ivars->power_action);
	/* The system must not be left waiting for an answer about power. */
	if (ivars->power_wait) {
		ivars->power_wait = false;
		SetPowerState(ivars->power_flags, SUPERDISPATCH);
	}
	ivars->client = nullptr;
	ivars->nb_secondary = 0;
	for (i = 0; i < PCIPASS_MAX_CLIENTS; i++)
		ivars->clients[i] = nullptr;
	for (i = 0; i < PCIPASS_DMA_SLOTS; i++)
		pcipass_dma_release(&ivars->dma[i]);
	if (ivars->pci != nullptr) {
		if (ivars->open)
			ivars->pci->Close(this, 0);
		ivars->open = false;
		OSSafeReleaseNULL(ivars->pci);
	}
	LOG("stopped");
	return Stop(provider, SUPERDISPATCH);
}

/*
 * A connection that is ended can no longer call, and the device is free for
 * the next process. The registers stay mapped in the process until it closes
 * the connection: the system does not let an extension unmap them.
 */
void
PCIPass::Revoke()
{
	int i, nb = 0;

	for (i = 0; i < PCIPASS_MAX_CLIENTS; i++)
		if (ivars->clients[i] != nullptr) {
			ivars->clients[i]->Terminate(0);
			nb++;
		}
	if (nb > 0)
		LOG("%d connections ended", nb);
}

static uint64_t
pcipass_deadline(uint64_t ns)
{
	static mach_timebase_info_data_t base;

	if (base.denom == 0)
		mach_timebase_info(&base);
	return mach_absolute_time() + ns * base.denom / base.numer;
}

void
PCIPass::PowerWait()
{
	ivars->power_timer->WakeAtTime(kIOTimerClockMachAbsoluteTime,
		pcipass_deadline(POWER_TICK_NS), 0);
}

/*
 * The system is answered when every connection has stopped, a little after
 * the last one, or when that has taken too long. Processes were told of the
 * sleep before this extension was: this gives a slow one time to finish.
 */
void
IMPL(PCIPass, PowerTimer)
{
	int i, nb = 0;

	(void)action; (void)time;
	if (!ivars->power_wait)
		return;
	for (i = 0; i < PCIPASS_MAX_CLIENTS; i++)
		nb += ivars->clients[i] != nullptr;
	ivars->power_ticks++;
	ivars->power_quiet = nb == 0 ? ivars->power_quiet + 1 : 0;
	if (ivars->power_quiet < 2 && ivars->power_ticks < POWER_TICKS_MAX &&
			ivars->power_timer != nullptr) {
		PowerWait();
		return;
	}
	if (nb != 0)
		LOG("%d connections did not end: the power goes all the same", nb);
	ivars->power_wait = false;
	SetPowerState(ivars->power_flags, SUPERDISPATCH);
}

kern_return_t
IMPL(PCIPass, SetPowerState)
{
	if ((powerFlags & kIOServicePowerCapabilityOn) == 0) {
		int i, nb = 0;

		ivars->asleep = true;
		for (i = 0; i < PCIPASS_MAX_CLIENTS; i++)
			nb += ivars->clients[i] != nullptr;
		LOG("power going (0x%x), %d connections", powerFlags, nb);
		if (nb > 0 && ivars->power_timer != nullptr && !ivars->power_wait) {
			Revoke();
			ivars->power_flags = powerFlags;
			ivars->power_ticks = 0;
			ivars->power_quiet = 0;
			ivars->power_wait = true;
			PowerWait();
			/* Answered by PowerTimer(). */
			return kIOReturnSuccess;
		}
		if (nb > 0)
			Revoke();
	} else if (ivars->asleep) {
		ivars->asleep = false;
		if (ivars->pci != nullptr && ivars->open) {
			uint16_t command = 0;

			/* As Start() left it: the next process starts with a reset. */
			ivars->pci->ConfigurationRead16(kIOPCIConfigurationOffsetCommand, &command);
			command |= kIOPCICommandMemorySpace;
			command &= ~kIOPCICommandBusMaster;
			ivars->pci->ConfigurationWrite16(kIOPCIConfigurationOffsetCommand, command);
		}
		LOG("power back");
	}
	return SetPowerState(powerFlags, SUPERDISPATCH);
}

kern_return_t
IMPL(PCIPass, NewUserClient)
{
	IOService *client = nullptr;
	kern_return_t ret;

	ret = Create(this, "UserClientProperties", &client);
	if (ret != kIOReturnSuccess) {
		LOG("no user client 0x%x", ret);
		return ret;
	}
	PCIPassUserClient *pass = OSDynamicCast(PCIPassUserClient, client);

	if (pass == nullptr) {
		client->release();
		return kIOReturnError;
	}
	/* Before its Start(), which is where it asks for the device. */
	pass->SetRole(type);
	*userClient = pass;
	return kIOReturnSuccess;
}

/* Map memory for the device and report where the device finds it. */
static kern_return_t
pcipass_dma_map(PCIPass_IVars *iv, IOMemoryDescriptor *memory, IOUserClientMethodArguments *a)
{
	IOAddressSegment segs[PCIPASS_MAX_SEGS];
	struct pcipass_seg out[PCIPASS_MAX_SEGS];
	IODMACommandSpecification spec = {};
	uint32_t i, nb = PCIPASS_MAX_SEGS;
	uint64_t flags = 0, length = 0;
	struct pcipass_dma *d = nullptr;
	kern_return_t ret;
	int slot;

	for (slot = 0; slot < PCIPASS_DMA_SLOTS; slot++)
		if (iv->dma[slot].memory == nullptr) {
			d = &iv->dma[slot];
			break;
		}
	if (d == nullptr)
		return kIOReturnNoResources;
	ret = memory->GetLength(&length);
	if (ret != kIOReturnSuccess)
		return ret;
	spec.options = kIODMACommandSpecificationNoOptions;
	spec.maxAddressBits = 64;
	ret = IODMACommand::Create(iv->pci, kIODMACommandCreateNoOptions, &spec, &d->command);
	if (ret != kIOReturnSuccess) {
		LOG("dma command 0x%x", ret);
		return ret;
	}
	ret = d->command->PrepareForDMA(kIODMACommandPrepareForDMANoOptions, memory, 0, length,
		&flags, &nb, segs);
	if (ret != kIOReturnSuccess) {
		LOG("prepare of %llu bytes failed 0x%x", length, ret);
		OSSafeReleaseNULL(d->command);
		return ret;
	}
	memory->retain();
	d->memory = memory;
	for (i = 0; i < nb; i++) {
		out[i].address = segs[i].address;
		out[i].length = segs[i].length;
	}
	a->scalarOutput[0] = (uint64_t)slot;
	a->scalarOutput[1] = nb;
	a->scalarOutputCount = 2;
	a->structureOutput = OSData::withBytes(out, nb * sizeof(out[0]));
	return kIOReturnSuccess;
}

/* A secondary process reads; all that changes the device is the owner's. */
static bool
pcipass_secondary_may(uint64_t selector)
{
	switch (selector) {
	case PCIPASS_INFO:
	case PCIPASS_BAR_INFO:
	case PCIPASS_CFG_READ:
	case PCIPASS_MMIO_READ32:
	case PCIPASS_RESET_STATUS:
		return true;
	}
	return false;
}

kern_return_t
PCIPass::Call(IOUserClientMethodArguments *a, uint32_t role)
{
	const uint64_t *in = a->scalarInput;
	uint32_t nin = a->scalarInputCount;
	uint64_t *out = a->scalarOutput;
	kern_return_t ret = kIOReturnSuccess;
	IOPCIDevice *pci = ivars->pci;

	if (pci == nullptr || !ivars->open)
		return kIOReturnNotOpen;
	if (ivars->asleep)
		return kIOReturnOffline;
	if (role != PCIPASS_OPEN_OWNER && !pcipass_secondary_may(a->selector))
		return kIOReturnNotPermitted;

	switch (a->selector) {
	case PCIPASS_INFO: {
		uint32_t id = 0;
		uint8_t bus = 0, dev = 0, fn = 0;

		if (a->scalarOutputCount < 3)
			return kIOReturnBadArgument;
		pci->ConfigurationRead32(kIOPCIConfigurationOffsetVendorID, &id);
		pci->GetBusDeviceFunction(&bus, &dev, &fn);
		out[0] = id;
		out[1] = (uint64_t)bus << 16 | (uint64_t)dev << 8 | fn;
		out[2] = PCIPASS_ABI_VERSION;
		a->scalarOutputCount = 3;
		break;
	}
	case PCIPASS_BAR_INFO: {
		uint8_t index = 0, type = 0;
		uint64_t size = 0;

		if (nin < 1 || a->scalarOutputCount < 3)
			return kIOReturnBadArgument;
		ret = pci->GetBARInfo((uint8_t)in[0], &index, &size, &type);
		if (ret != kIOReturnSuccess)
			return ret;
		out[0] = index;
		out[1] = size;
		out[2] = type;
		a->scalarOutputCount = 3;
		break;
	}
	case PCIPASS_CFG_READ: {
		uint32_t v32 = 0;
		uint16_t v16 = 0;
		uint8_t v8 = 0;

		if (nin < 2 || a->scalarOutputCount < 1)
			return kIOReturnBadArgument;
		if (in[1] == 4) {
			pci->ConfigurationRead32(in[0], &v32);
			out[0] = v32;
		} else if (in[1] == 2) {
			pci->ConfigurationRead16(in[0], &v16);
			out[0] = v16;
		} else if (in[1] == 1) {
			pci->ConfigurationRead8(in[0], &v8);
			out[0] = v8;
		} else {
			return kIOReturnBadArgument;
		}
		a->scalarOutputCount = 1;
		break;
	}
	case PCIPASS_CFG_WRITE:
		if (nin < 3)
			return kIOReturnBadArgument;
		if (in[1] == 4)
			pci->ConfigurationWrite32(in[0], (uint32_t)in[2]);
		else if (in[1] == 2)
			pci->ConfigurationWrite16(in[0], (uint16_t)in[2]);
		else if (in[1] == 1)
			pci->ConfigurationWrite8(in[0], (uint8_t)in[2]);
		else
			return kIOReturnBadArgument;
		break;
	case PCIPASS_MMIO_READ32: {
		uint32_t v = 0;

		if (nin < 2 || a->scalarOutputCount < 1)
			return kIOReturnBadArgument;
		pci->MemoryRead32((uint8_t)in[0], in[1], &v);
		out[0] = v;
		a->scalarOutputCount = 1;
		break;
	}
	case PCIPASS_MMIO_WRITE32:
		if (nin < 3)
			return kIOReturnBadArgument;
		pci->MemoryWrite32((uint8_t)in[0], in[1], (uint32_t)in[2]);
		break;
	case PCIPASS_DMA_ALLOC: {
		IOBufferMemoryDescriptor *buf = nullptr;

		if (nin < 1 || a->scalarOutputCount < 2)
			return kIOReturnBadArgument;
		ret = IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut, in[0], 16384, &buf);
		if (ret != kIOReturnSuccess) {
			LOG("no buffer of %llu bytes 0x%x", in[0], ret);
			return ret;
		}
		buf->SetLength(in[0]);
		ret = pcipass_dma_map(ivars, buf, a);
		buf->release();
		break;
	}
	case PCIPASS_DMA_MAP_CALLER:
		if (a->structureInputDescriptor == nullptr || a->scalarOutputCount < 2)
			return kIOReturnBadArgument;
		ret = pcipass_dma_map(ivars, a->structureInputDescriptor, a);
		break;
	case PCIPASS_INTR_ENABLE: {
		IODispatchQueue *queue = nullptr;
		uint64_t type = 0;
		uint32_t index;

		if (a->completion == nullptr)
			return kIOReturnBadArgument;
		if (ivars->intr != nullptr)
			return kIOReturnBusy;
		ret = pci->ConfigureInterrupts(kIOInterruptTypePCIMessaged, 1, 1, 0);
		if (ret != kIOReturnSuccess) {
			LOG("no message interrupt 0x%x", ret);
			return ret;
		}
		for (index = 0; index < 32; index++)
			if (IOInterruptDispatchSource::GetInterruptType(pci, index, &type) ==
					kIOReturnSuccess && (type & kIOInterruptTypePCIMessaged) != 0)
				break;
		if (index == 32)
			return kIOReturnNotFound;
		ret = CopyDispatchQueue(kIOServiceDefaultQueueName, &queue);
		if (ret != kIOReturnSuccess)
			return ret;
		ret = IOInterruptDispatchSource::Create(pci, index, queue, &ivars->intr);
		queue->release();
		if (ret == kIOReturnSuccess)
			ret = CreateActionInterruptOccurred(0, &ivars->intr_action);
		if (ret == kIOReturnSuccess)
			ret = ivars->intr->SetHandler(ivars->intr_action);
		if (ret == kIOReturnSuccess) {
			a->completion->retain();
			ivars->intr_notify = a->completion;
			ret = ivars->intr->SetEnableWithCompletion(true, nullptr);
		}
		if (ret != kIOReturnSuccess) {
			LOG("interrupt source %u failed 0x%x", index, ret);
			InterruptsOff();
		}
		break;
	}
	case PCIPASS_RESET: {
		static const uint32_t types[] = { kIOPCIDeviceResetTypeFunctionReset,
			kIOPCIDeviceResetTypeHotReset, kIOPCIDeviceResetTypeWarmReset };

		if (nin < 1 || in[0] > 2 || a->scalarOutputCount < 1)
			return kIOReturnBadArgument;
		out[0] = (uint32_t)pci->Reset(types[in[0]], 0);
		a->scalarOutputCount = 1;
		pcipass_bus_master(pci, true);
		break;
	}
	case PCIPASS_RESET_STATUS:
		if (a->scalarOutputCount < 2)
			return kIOReturnBadArgument;
		out[0] = ivars->reset_function;
		out[1] = ivars->reset_hot;
		a->scalarOutputCount = 2;
		break;
	case PCIPASS_INTR_DISABLE:
		InterruptsOff();
		break;
	case PCIPASS_REVOKE:
		Revoke();
		break;
	case PCIPASS_DMA_FREE:
		if (nin < 1 || in[0] >= PCIPASS_DMA_SLOTS)
			return kIOReturnBadArgument;
		pcipass_dma_release(&ivars->dma[in[0]]);
		break;
	default:
		ret = kIOReturnUnsupported;
	}
	return ret;
}

kern_return_t
PCIPass::CopyMemory(uint64_t type, IOMemoryDescriptor **memory, uint32_t role)
{
	if (ivars->pci == nullptr || !ivars->open)
		return kIOReturnNotOpen;
	if (ivars->asleep)
		return kIOReturnOffline;
	if (type < 6)
		return ivars->pci->_CopyDeviceMemoryWithIndex(type, memory, this);
	if (role != PCIPASS_OPEN_OWNER)
		return kIOReturnNotPermitted;
	if (type >= PCIPASS_MEM_DMA(0) && type < PCIPASS_MEM_DMA(PCIPASS_DMA_SLOTS)) {
		IOMemoryDescriptor *m = ivars->dma[type - PCIPASS_MEM_DMA(0)].memory;

		if (m == nullptr)
			return kIOReturnNotFound;
		m->retain();
		*memory = m;
		return kIOReturnSuccess;
	}
	return kIOReturnBadArgument;
}

bool
PCIPassUserClient::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(PCIPassUserClient_IVars, 1);
	return ivars != nullptr;
}

void
PCIPassUserClient::free()
{
	IOSafeDeleteNULL(ivars, PCIPassUserClient_IVars, 1);
	super::free();
}

void
PCIPassUserClient::SetRole(uint32_t role)
{
	ivars->role = role;
}

kern_return_t
IMPL(PCIPassUserClient, Start)
{
	kern_return_t ret = Start(provider, SUPERDISPATCH);

	if (ret != kIOReturnSuccess)
		return ret;
	ivars->owner = OSDynamicCast(PCIPass, provider);
	if (ivars->owner == nullptr)
		return kIOReturnBadArgument;
	ivars->owner->retain();
	ret = ivars->owner->ClientOpen(this, ivars->role);
	if (ret != kIOReturnSuccess)
		OSSafeReleaseNULL(ivars->owner);
	return ret;
}

kern_return_t
IMPL(PCIPassUserClient, Stop)
{
	if (ivars->owner != nullptr)
		ivars->owner->ClientClose(this, ivars->role);
	OSSafeReleaseNULL(ivars->owner);
	return Stop(provider, SUPERDISPATCH);
}

kern_return_t
PCIPassUserClient::ExternalMethod(uint64_t selector, IOUserClientMethodArguments *arguments,
	const IOUserClientMethodDispatch *dispatch, OSObject *target, void *reference)
{
	(void)selector; (void)dispatch; (void)target; (void)reference;
	if (ivars->owner == nullptr)
		return kIOReturnNotAttached;
	return ivars->owner->Call(arguments, ivars->role);
}

kern_return_t
IMPL(PCIPassUserClient, CopyClientMemoryForType)
{
	(void)options;
	if (ivars->owner == nullptr)
		return kIOReturnNotAttached;
	return ivars->owner->CopyMemory(type, memory, ivars->role);
}
