/* SPDX-License-Identifier: BSD-3-Clause */
#include <os/log.h>
#include <DriverKit/IOLib.h>
#include <DriverKit/IOUserServer.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <DriverKit/IOMemoryMap.h>
#include <DriverKit/IODispatchQueue.h>
#include <DriverKit/IODataQueueDispatchSource.h>
#include <DriverKit/OSAction.h>
#include <NetworkingDriverKit/NetworkingDriverKit.h>

#include "HostIf.h"
#include "HostIfControl.h"
#include "HostIfUserClient.h"
#include "hostif_abi.h"

#define LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "HostIf: " fmt, ##__VA_ARGS__)

#define HOSTIF_PACKETS 2048
#define HOSTIF_QUEUE 512
#define HOSTIF_BURST 32

struct HostIf_IVars {
	bool flow;                       /* the card does flow control */
	IODispatchQueue *queue;
	IOUserNetworkPacketBufferPool *pool;
	IOUserNetworkTxSubmissionQueue *txs;
	IOUserNetworkTxCompletionQueue *txc;
	IOUserNetworkRxSubmissionQueue *rxs;
	IOUserNetworkRxCompletionQueue *rxc;
	OSAction *tx_action;
	IOBufferMemoryDescriptor *shared_memory;
	IOMemoryMap *shared_map;
	struct hostif_shared *shared;
	IOUserClient *client;  /* the process at the other end */
	bool registered;       /* macOS has the interface */
	bool enabled;
	bool link;
	uint8_t mac[6];
};

struct HostIfUserClient_IVars {
	HostIfControl *control;
	HostIf *owner;         /* the interface this process is the other end of, once it has said which */
};

#define HOSTIF_INTERFACES 8

struct HostIfControl_IVars {
	/* One for each address a process has come with; they stay until the driver stops. */
	HostIf *interface[HOSTIF_INTERFACES];
};

bool
HostIf::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(HostIf_IVars, 1);
	return ivars != nullptr;
}

void
HostIf::free()
{
	IOSafeDeleteNULL(ivars, HostIf_IVars, 1);
	super::free();
}

/* The speeds, as the process and as macOS name them. Fibre and cable kinds are not told apart. */
static const struct {
	uint32_t cap, mbps, full, media;
} hostif_speeds[] = {
	{ HOSTIF_CAP_10_HALF, 10, 0, kIOUserNetworkMediaEthernet10BaseT | kIOUserNetworkMediaOptionHalfDuplex },
	{ HOSTIF_CAP_10_FULL, 10, 1, kIOUserNetworkMediaEthernet10BaseT | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_100_HALF, 100, 0, kIOUserNetworkMediaEthernet100BaseTX | kIOUserNetworkMediaOptionHalfDuplex },
	{ HOSTIF_CAP_100_FULL, 100, 1, kIOUserNetworkMediaEthernet100BaseTX | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_1G, 1000, 1, kIOUserNetworkMediaEthernet1000BaseT | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_2_5G, 2500, 1, kIOUserNetworkMediaEthernet2500BaseT | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_5G, 5000, 1, kIOUserNetworkMediaEthernet5000BaseT | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_10G, 10000, 1, kIOUserNetworkMediaEthernet10GBaseT | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_25G, 25000, 1, kIOUserNetworkMediaEthernet25GBaseCR | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_40G, 40000, 1, kIOUserNetworkMediaEthernet40GBaseCR4 | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_50G, 50000, 1, kIOUserNetworkMediaEthernet50GBaseCR2 | kIOUserNetworkMediaOptionFullDuplex },
	{ HOSTIF_CAP_100G, 100000, 1, kIOUserNetworkMediaEthernet100GBaseCR4 | kIOUserNetworkMediaOptionFullDuplex },
};
#define HOSTIF_NB_SPEEDS (sizeof(hostif_speeds) / sizeof(hostif_speeds[0]))

/* The link as it is, in macOS's words. */
static uint32_t
hostif_media(uint64_t mbps, bool full)
{
	uint32_t i, media = kIOUserNetworkMediaEthernetAuto;

	for (i = 0; i < HOSTIF_NB_SPEEDS; i++)
		if (hostif_speeds[i].mbps == mbps && (hostif_speeds[i].full != 0) == full)
			media = hostif_speeds[i].media;
	return media;
}

kern_return_t
IMPL(HostIf, Start)
{
	uint64_t address = 0, length = 0;
	kern_return_t ret;

	ret = Start(provider, SUPERDISPATCH);
	if (ret != kIOReturnSuccess) {
		LOG("super start 0x%x", ret);
		return ret;
	}
	ret = CopyDispatchQueue(kIOServiceDefaultQueueName, &ivars->queue);
	if (ret != kIOReturnSuccess)
		return ret;
	ret = IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut, HOSTIF_SHARED_BYTES, 16384,
		&ivars->shared_memory);
	if (ret == kIOReturnSuccess) {
		ivars->shared_memory->SetLength(HOSTIF_SHARED_BYTES);
		ret = ivars->shared_memory->CreateMapping(0, 0, 0, 0, 0, &ivars->shared_map);
	}
	if (ret != kIOReturnSuccess) {
		LOG("shared memory 0x%x", ret);
		return ret;
	}
	address = ivars->shared_map->GetAddress();
	length = ivars->shared_map->GetLength();
	if (address == 0 || length < HOSTIF_SHARED_BYTES)
		return kIOReturnNoMemory;
	ivars->shared = (struct hostif_shared *)address;
	memset(ivars->shared, 0, HOSTIF_SHARED_HEADER);
	ivars->shared->version = HOSTIF_ABI_VERSION;
	ivars->shared->slots = HOSTIF_SLOTS;
	ivars->shared->slot_size = HOSTIF_SLOT_SIZE;
	ivars->shared->mtu = 1500;
	ivars->shared->host_sleeps = 1;
	/*
	 * macOS gets the interface when Register() is called with its
	 * address, right after this.
	 */
	LOG("an interface started");
	return kIOReturnSuccess;
}

/* Give macOS the interface. Once: it then stays, cable out, when the process goes. */
kern_return_t
HostIf::Register(const uint8_t *mac, uint32_t caps)
{
	IOUserNetworkMACAddress address;
	IOUserNetworkMediaType media[1 + HOSTIF_NB_SPEEDS] = { kIOUserNetworkMediaEthernetAuto };
	uint32_t nb_media = 1, k;
	IOUserNetworkPacketBufferPoolOptions options = {};
	IOUserNetworkPacketQueue *queues[4];
	IODataQueueDispatchSource *source = nullptr;
	kern_return_t ret;

	memcpy(address.octet, mac, 6);
	options.packetCount = HOSTIF_PACKETS;
	options.bufferCount = HOSTIF_PACKETS;
	options.bufferSize = HOSTIF_SLOT_SIZE;
	options.maxBuffersPerPacket = 1;
	options.memorySegmentSize = 0;
	options.poolFlags = PoolFlagMapToDext | PoolFlagVirtualDevice;
	options.dmaSpecification.maxAddressBits = 64;
	ret = IOUserNetworkPacketBufferPool::CreateWithOptions(this, "HostIf", &options, &ivars->pool);
	if (ret != kIOReturnSuccess) {
		LOG("pool 0x%x", ret);
		return ret;
	}
	ret = IOUserNetworkTxSubmissionQueue::Create(ivars->pool, this, HOSTIF_QUEUE, 0,
		ivars->queue, &ivars->txs);
	if (ret == kIOReturnSuccess)
		ret = IOUserNetworkTxCompletionQueue::Create(ivars->pool, this, HOSTIF_QUEUE, 0,
			ivars->queue, &ivars->txc);
	if (ret == kIOReturnSuccess)
		ret = IOUserNetworkRxSubmissionQueue::Create(ivars->pool, this, HOSTIF_QUEUE, 0,
			ivars->queue, &ivars->rxs);
	if (ret == kIOReturnSuccess)
		ret = IOUserNetworkRxCompletionQueue::Create(ivars->pool, this, HOSTIF_QUEUE, 0,
			ivars->queue, &ivars->rxc);
	if (ret != kIOReturnSuccess) {
		LOG("queues 0x%x", ret);
		return ret;
	}
	ret = CreateActionTxAvailable(0, &ivars->tx_action);
	if (ret == kIOReturnSuccess)
		ret = ivars->txs->CopyDataQueue(&source);
	if (ret == kIOReturnSuccess) {
		ret = source->SetDataAvailableHandler(ivars->tx_action);
		source->release();
	}
	if (ret != kIOReturnSuccess) {
		LOG("transmit handler 0x%x", ret);
		return ret;
	}
	/* Automatic, and each speed the card has: nothing it has not. */
	for (k = 0; k < HOSTIF_NB_SPEEDS; k++)
		if ((caps & hostif_speeds[k].cap) != 0)
			media[nb_media++] = hostif_speeds[k].media |
				((caps & HOSTIF_CAP_FLOW) != 0 ? kIOUserNetworkMediaOptionFlowControl : 0);
	ivars->flow = (caps & HOSTIF_CAP_FLOW) != 0;
	ReportAvailableMediaTypes(media, nb_media);
	queues[0] = ivars->txs;
	queues[1] = ivars->txc;
	queues[2] = ivars->rxs;
	queues[3] = ivars->rxc;
	ret = RegisterEthernetInterface(address, ivars->pool, queues, 4);
	if (ret != kIOReturnSuccess) {
		LOG("register interface 0x%x", ret);
		return ret;
	}
	memcpy(ivars->mac, mac, 6);
	ivars->registered = true;
	LOG("interface registered");
	/* Again: what makes the interface of it matches now that there is one. */
	return RegisterService();
}

kern_return_t
IMPL(HostIf, Stop)
{
	ivars->client = nullptr;
	OSSafeReleaseNULL(ivars->tx_action);
	OSSafeReleaseNULL(ivars->txs);
	OSSafeReleaseNULL(ivars->txc);
	OSSafeReleaseNULL(ivars->rxs);
	OSSafeReleaseNULL(ivars->rxc);
	OSSafeReleaseNULL(ivars->pool);
	ivars->shared = nullptr;
	OSSafeReleaseNULL(ivars->shared_map);
	OSSafeReleaseNULL(ivars->shared_memory);
	OSSafeReleaseNULL(ivars->queue);
	return Stop(provider, SUPERDISPATCH);
}

static inline uint8_t *
hostif_data(IOUserNetworkPacket *packet)
{
	return (uint8_t *)(uintptr_t)packet->getDataVirtualAddress() + packet->getDataOffset();
}

/* macOS has frames to send: into from_host, or let go of if nobody takes them. */
void
IMPL(HostIf, TxAvailable)
{
	IOUserNetworkPacket *packets[HOSTIF_BURST];
	struct hostif_shared *sh = ivars->shared;
	uint32_t i, n;

	(void)action;
	while ((n = ivars->txs->DequeuePackets(packets, HOSTIF_BURST)) > 0) {
		for (i = 0; i < n; i++) {
			uint32_t len = packets[i]->getDataLength();
			uint32_t head = __atomic_load_n(&sh->from_host.head, __ATOMIC_RELAXED);
			uint32_t tail;
			struct hostif_slot *slot;

			if (ivars->client == nullptr || !ivars->link)
				continue;
			/* Reuse a slot only after the client has finished copying it. */
			tail = __atomic_load_n(&sh->from_host.tail, __ATOMIC_ACQUIRE);
			if (len > HOSTIF_FRAME_MAX || head - tail >= HOSTIF_SLOTS) {
				__atomic_fetch_add(&sh->drop_from_host, 1, __ATOMIC_RELAXED);
				continue;
			}
			slot = hostif_slot(sh, 1, head);
			memcpy(slot->data, hostif_data(packets[i]), len);
			slot->len = len;
			__atomic_store_n(&sh->from_host.head, head + 1, __ATOMIC_RELEASE);
		}
		ivars->txc->EnqueuePackets(packets, n);
	}
}

/* The process has frames for macOS in to_host. */
void
HostIf::ToHost()
{
	struct hostif_shared *sh = ivars->shared;
	IOUserNetworkPacket *packets[HOSTIF_BURST];
	uint32_t done = 0;

	if (sh == nullptr || !ivars->registered)
		return;
	for (;;) {
		if (done >= HOSTIF_SLOTS) {
			/*
			 * A process that never stops sending must not keep this
			 * queue to itself: the rest later, behind what else waits.
			 */
			ivars->queue->DispatchAsync(^{
				ToHost();
			});
			return;
		}
		uint32_t tail = __atomic_load_n(&sh->to_host.tail, __ATOMIC_RELAXED);
		uint32_t head = __atomic_load_n(&sh->to_host.head, __ATOMIC_ACQUIRE);
		uint32_t waiting = head - tail;
		uint32_t i, n;

		if (waiting == 0) {
			/* Say so, then look once more: a frame may have come in between. */
			__atomic_store_n(&sh->host_sleeps, 1, __ATOMIC_SEQ_CST);
			if (__atomic_load_n(&sh->to_host.head, __ATOMIC_SEQ_CST) == tail)
				return;
			__atomic_store_n(&sh->host_sleeps, 0, __ATOMIC_SEQ_CST);
			continue;
		}
		if (waiting > HOSTIF_SLOTS) {
			/* Not ours to trust: the process wrote nonsense. Start over. */
			__atomic_store_n(&sh->to_host.tail, head, __ATOMIC_RELEASE);
			continue;
		}
		if (waiting > HOSTIF_BURST)
			waiting = HOSTIF_BURST;
		n = ivars->enabled ? ivars->rxs->DequeuePackets(packets, waiting) : 0;
		if (n == 0) {
			/* macOS gave no buffer: these are lost, as on a full receive ring. */
			__atomic_fetch_add(&sh->drop_to_host, waiting, __ATOMIC_RELAXED);
			__atomic_store_n(&sh->to_host.tail, tail + waiting, __ATOMIC_RELEASE);
			done += waiting;
			continue;
		}
		for (i = 0; i < n; i++) {
			struct hostif_slot *slot = hostif_slot(sh, 0, tail + i);
			uint32_t len = slot->len;

			if (len > HOSTIF_FRAME_MAX)
				len = 0;
			packets[i]->setDataOffset(0);
			memcpy(hostif_data(packets[i]), slot->data, len);
			packets[i]->setDataLength(len);
		}
		__atomic_store_n(&sh->to_host.tail, tail + n, __ATOMIC_RELEASE);
		ivars->rxc->EnqueuePackets(packets, n);
		done += n;
	}
}

kern_return_t
IMPL(HostIf, SetInterfaceEnable)
{
	ivars->enabled = isEnable;
	if (ivars->shared != nullptr)
		__atomic_store_n(&ivars->shared->if_up, isEnable, __ATOMIC_RELAXED);
	ivars->txs->SetEnable(isEnable);
	ivars->txc->SetEnable(isEnable);
	ivars->rxs->SetEnable(isEnable);
	ivars->rxc->SetEnable(isEnable);
	LOG("interface %s", isEnable ? "up" : "down");
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, SetPromiscuousModeEnable)
{
	(void)enable;
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, SetMulticastAddresses)
{
	(void)addresses; (void)count;
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, SetAllMulticastModeEnable)
{
	(void)enable;
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, SelectMediaType)
{
	struct hostif_shared *sh = ivars->shared;
	uint32_t k, plain = mediaType & ~(uint32_t)kIOUserNetworkMediaOptionFlowControl;
	uint32_t speed = 0, full = 1;

	/* The user's choice: the process does it to the card. */
	if (sh == nullptr)
		return kIOReturnNotReady;
	if (plain != kIOUserNetworkMediaEthernetAuto) {
		for (k = 0; k < HOSTIF_NB_SPEEDS; k++)
			if (hostif_speeds[k].media == plain)
				break;
		if (k == HOSTIF_NB_SPEEDS)
			return kIOReturnUnsupported;
		speed = hostif_speeds[k].mbps;
		full = hostif_speeds[k].full;
	}
	__atomic_store_n(&sh->want_speed, speed, __ATOMIC_RELAXED);
	__atomic_store_n(&sh->want_duplex, full, __ATOMIC_RELAXED);
	__atomic_fetch_add(&sh->want_seq, 1, __ATOMIC_RELEASE);
	LOG("macOS chose %u Mb/s%s", speed, speed == 0 ? " (automatic)" : full ? "" : " half duplex");
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, SetWakeOnMagicPacketEnable)
{
	(void)enable;
	return kIOReturnUnsupported;
}

kern_return_t
IMPL(HostIf, SetMTU)
{
	if (mtu > HOSTIF_FRAME_MAX - 18)
		return kIOReturnBadArgument;
	if (ivars->shared != nullptr)
		__atomic_store_n(&ivars->shared->mtu, mtu, __ATOMIC_RELAXED);
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, GetMaxTransferUnit)
{
	*mtu = HOSTIF_FRAME_MAX - 18;
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, SetHardwareAssists)
{
	(void)hardwareAssists;
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIf, GetHardwareAssists)
{
	*hardwareAssists = 0;
	return kIOReturnSuccess;
}

bool
HostIf::Busy()
{
	return ivars->client != nullptr;
}

bool
HostIf::Has(const uint8_t *mac)
{
	return ivars->registered && memcmp(ivars->mac, mac, 6) == 0;
}

kern_return_t
HostIf::ClientOpen(IOUserClient *client)
{
	if (ivars->shared == nullptr || !ivars->registered)
		return kIOReturnNotReady;
	if (ivars->client != nullptr)
		return kIOReturnExclusiveAccess;
	/* What the last process left in the rings is nobody's. */
	__atomic_store_n(&ivars->shared->to_host.head, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&ivars->shared->to_host.tail, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&ivars->shared->from_host.head, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&ivars->shared->from_host.tail, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&ivars->shared->host_sleeps, 1, __ATOMIC_RELAXED);
	ivars->client = client;
	LOG("a process is the other end");
	return kIOReturnSuccess;
}

void
HostIf::ClientClose(IOUserClient *client)
{
	if (ivars->client != client)
		return;
	ivars->client = nullptr;
	if (ivars->registered && ivars->link)
		ReportLinkStatus(kIOUserNetworkLinkStatusInactive, kIOUserNetworkMediaEthernetAuto);
	ivars->link = false;
	LOG("the process is gone: cable out");
}

kern_return_t
HostIf::Call(IOUserClientMethodArguments *a)
{
	const uint64_t *in = a->scalarInput;
	uint32_t nin = a->scalarInputCount;
	kern_return_t ret = kIOReturnSuccess;

	switch (a->selector) {
	case HOSTIF_ATTACH:
		/* The process has this interface: the cable goes in. */
		if (nin < 2)
			return kIOReturnBadArgument;
		ivars->link = true;
		ReportLinkStatus(kIOUserNetworkLinkStatusActive, hostif_media(in[1], nin < 4 || in[3] != 0) |
			(ivars->flow ? kIOUserNetworkMediaOptionFlowControl : 0));
		ReportDataBandwidths(in[1] * 1000000, in[1] * 1000000, in[1] * 1000000, in[1] * 1000000);
		break;
	case HOSTIF_LINK:
		if (nin < 2)
			return kIOReturnBadArgument;
		if (!ivars->registered)
			return kIOReturnNotReady;
		ivars->link = in[0] != 0;
		ReportLinkStatus(ivars->link ? kIOUserNetworkLinkStatusActive :
			kIOUserNetworkLinkStatusInactive,
			ivars->link ? hostif_media(in[1], nin < 3 || in[2] != 0) |
			(ivars->flow ? kIOUserNetworkMediaOptionFlowControl : 0) :
			kIOUserNetworkMediaEthernetAuto);
		if (ivars->link)
			ReportDataBandwidths(in[1] * 1000000, in[1] * 1000000, in[1] * 1000000, in[1] * 1000000);
		break;
	case HOSTIF_KICK:
		ToHost();
		break;
	default:
		ret = kIOReturnUnsupported;
	}
	return ret;
}

kern_return_t
HostIf::CopyMemory(uint64_t type, IOMemoryDescriptor **memory)
{
	if (type != HOSTIF_MEM_SHARED || ivars->shared_memory == nullptr)
		return kIOReturnBadArgument;
	ivars->shared_memory->retain();
	*memory = ivars->shared_memory;
	return kIOReturnSuccess;
}

bool
HostIfControl::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(HostIfControl_IVars, 1);
	return ivars != nullptr;
}

void
HostIfControl::free()
{
	IOSafeDeleteNULL(ivars, HostIfControl_IVars, 1);
	super::free();
}

kern_return_t
IMPL(HostIfControl, Start)
{
	kern_return_t ret = Start(provider, SUPERDISPATCH);

	if (ret != kIOReturnSuccess)
		return ret;
	LOG("started, no interface yet");
	return RegisterService();
}

kern_return_t
IMPL(HostIfControl, Stop)
{
	int i;

	for (i = 0; i < HOSTIF_INTERFACES; i++)
		OSSafeReleaseNULL(ivars->interface[i]);
	return Stop(provider, SUPERDISPATCH);
}

/*
 * The interface with this address: the one a process had before under it,
 * so that macOS finds a card that comes back where it left it, or a new one.
 */
kern_return_t
HostIfControl::Attach(const uint8_t *mac, uint32_t caps, HostIf **interface)
{
	IOService *service = nullptr;
	HostIf *made;
	kern_return_t ret;
	int i, room = -1;

	for (i = 0; i < HOSTIF_INTERFACES; i++) {
		if (ivars->interface[i] == nullptr) {
			if (room < 0)
				room = i;
		} else if (ivars->interface[i]->Has(mac)) {
			*interface = ivars->interface[i];
			return kIOReturnSuccess;
		}
	}
	if (room < 0) {
		/* Full: the place of one that no process is the other end of. */
		for (i = 0; i < HOSTIF_INTERFACES && room < 0; i++)
			if (!ivars->interface[i]->Busy())
				room = i;
		if (room < 0)
			return kIOReturnNoResources;
		ivars->interface[room]->Terminate(0);
		OSSafeReleaseNULL(ivars->interface[room]);
	}
	ret = Create(this, "InterfaceProperties", &service);
	if (ret != kIOReturnSuccess) {
		LOG("no interface service 0x%x", ret);
		return ret;
	}
	made = OSDynamicCast(HostIf, service);
	if (made == nullptr) {
		service->release();
		return kIOReturnError;
	}
	ret = made->Register(mac, caps);
	if (ret != kIOReturnSuccess) {
		made->Terminate(0);
		made->release();
		return ret;
	}
	ivars->interface[room] = made;
	*interface = made;
	return kIOReturnSuccess;
}

/* Development: a new version loads when these services are gone. */
void
HostIfControl::Leave()
{
	int i;

	for (i = 0; i < HOSTIF_INTERFACES; i++)
		if (ivars->interface[i] != nullptr)
			ivars->interface[i]->Terminate(0);
	Terminate(0);
}

kern_return_t
IMPL(HostIfControl, NewUserClient)
{
	IOService *client = nullptr;
	kern_return_t ret;

	(void)type;
	ret = Create(this, "UserClientProperties", &client);
	if (ret != kIOReturnSuccess) {
		LOG("no user client 0x%x", ret);
		return ret;
	}
	*userClient = OSDynamicCast(IOUserClient, client);
	if (*userClient == nullptr) {
		client->release();
		return kIOReturnError;
	}
	return kIOReturnSuccess;
}

bool
HostIfUserClient::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(HostIfUserClient_IVars, 1);
	return ivars != nullptr;
}

void
HostIfUserClient::free()
{
	IOSafeDeleteNULL(ivars, HostIfUserClient_IVars, 1);
	super::free();
}

kern_return_t
IMPL(HostIfUserClient, Start)
{
	kern_return_t ret = Start(provider, SUPERDISPATCH);

	if (ret != kIOReturnSuccess)
		return ret;
	ivars->control = OSDynamicCast(HostIfControl, provider);
	if (ivars->control == nullptr)
		return kIOReturnBadArgument;
	ivars->control->retain();
	return kIOReturnSuccess;
}

kern_return_t
IMPL(HostIfUserClient, Stop)
{
	if (ivars->owner != nullptr)
		ivars->owner->ClientClose(this);
	OSSafeReleaseNULL(ivars->owner);
	OSSafeReleaseNULL(ivars->control);
	return Stop(provider, SUPERDISPATCH);
}

kern_return_t
HostIfUserClient::ExternalMethod(uint64_t selector, IOUserClientMethodArguments *arguments,
	const IOUserClientMethodDispatch *dispatch, OSObject *target, void *reference)
{
	(void)dispatch; (void)target; (void)reference;
	if (ivars->control == nullptr)
		return kIOReturnNotAttached;
	if (selector == HOSTIF_INFO) {
		if (arguments->scalarOutputCount < 3)
			return kIOReturnBadArgument;
		arguments->scalarOutput[0] = HOSTIF_ABI_VERSION;
		arguments->scalarOutput[1] = HOSTIF_SLOTS;
		arguments->scalarOutput[2] = HOSTIF_SLOT_SIZE;
		arguments->scalarOutputCount = 3;
		return kIOReturnSuccess;
	}
#ifdef HOSTIF_DEV
	if (selector == HOSTIF_DEV_EXIT) {
		ivars->control->Leave();
		return kIOReturnSuccess;
	}
#endif
	if (selector == HOSTIF_ATTACH && ivars->owner == nullptr) {
		HostIf *interface = nullptr;
		kern_return_t ret;
		uint8_t mac[6];
		int i;

		if (arguments->scalarInputCount < 2)
			return kIOReturnBadArgument;
		for (i = 0; i < 6; i++)
			mac[i] = (uint8_t)(arguments->scalarInput[0] >> (8 * i));
		if ((mac[0] & 1) != 0)
			return kIOReturnBadArgument;
		ret = ivars->control->Attach(mac, arguments->scalarInputCount > 2 ?
			(uint32_t)arguments->scalarInput[2] : 0, &interface);
		if (ret == kIOReturnSuccess)
			ret = interface->ClientOpen(this);
		if (ret != kIOReturnSuccess)
			return ret;
		interface->retain();
		ivars->owner = interface;
	}
	if (ivars->owner == nullptr)
		return kIOReturnNotReady;
	return ivars->owner->Call(arguments);
}

kern_return_t
IMPL(HostIfUserClient, CopyClientMemoryForType)
{
	(void)options;
	if (ivars->owner == nullptr)
		return kIOReturnNotAttached;
	return ivars->owner->CopyMemory(type, memory);
}
