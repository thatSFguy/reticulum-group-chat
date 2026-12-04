// Package service is the forwarding daemon's top layer: it wires our own
// rns + lxmf packages into a roster-aware group-chat relay with
// slash-command moderation and replay-on-join.
package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thatSFguy/reticulum-go/lxmf"
	"github.com/thatSFguy/reticulum-go/rns"
	"github.com/thatSFguy/reticulum-group-chat/internal/commands"
	"github.com/thatSFguy/reticulum-group-chat/internal/config"
	"github.com/thatSFguy/reticulum-group-chat/internal/groupinfo"
	"github.com/thatSFguy/reticulum-group-chat/internal/history"
	"github.com/thatSFguy/reticulum-group-chat/internal/idmap"
	"github.com/thatSFguy/reticulum-group-chat/internal/logging"
	"github.com/thatSFguy/reticulum-group-chat/internal/roster"
)

// replyContentBudget WAS the byte cap on command replies back when
// Delivery.Send was opportunistic-only — large /users replies silently
// vanished because the prefixed msgpack body exceeded
// lxmf.MaxOpportunisticPayload (295). Since v1.1.0 Delivery.Send auto-
// routes oversized replies through a Reticulum Link, so the cap is no
// longer necessary: list commands return the full list and the wire
// path is chosen for us.
//
// We keep the constant defined for documentation + the truncation
// helper still works (callers that want a per-command cap can set
// Dispatcher.MaxReplyContentBytes themselves). The dispatcher wiring
// below uses 0 = unlimited.
const replyContentBudget = lxmf.MaxOpportunisticPayload - 16

// dedupMaxEntries caps how many recent inbound message_ids the dedup cache
// holds. Group-chat inbound volume is low, so an hour of ids is far smaller
// than this; the cap is only a memory backstop against a pathological flood.
const dedupMaxEntries = 50000

type Service struct {
	cfg        *config.Config
	identity   *rns.Identity
	transport  *rns.Transport
	delivery   *lxmf.Delivery
	roster     *roster.Roster
	history    *history.Log
	info       *groupinfo.Store
	dispatcher *commands.Dispatcher
	outbound   *OutboundQueue

	// idmap caches per-recipient LXMF message_id views for relayed
	// bubbles so reactions (fields[0x40]), comments (0x41),
	// continuations (0x42) and reply-to (fields[0x30]) can be rewritten
	// per recipient at fan-out time. Nil if cfg.Service.IDCacheTTL == 0
	// (the legacy "reactions don't bind" behavior).
	idmap *idmap.Cache

	// dedup drops inbound LXMF messages whose message_id was seen within
	// cfg.Service.DedupWindow, so a message Reticulum delivers more than
	// once isn't fanned out to the roster more than once. Nil when the
	// window is 0 (dedup disabled).
	dedup *dedupCache

	// instanceUnlock releases the single-instance lock taken in New (nil if
	// the platform doesn't enforce it or the lock was unavailable). Called
	// on shutdown; the OS also drops the flock on process exit regardless.
	instanceUnlock func()

	// announcePersist debounces announce-cache writes off the Transport
	// dispatcher goroutine; its run loop is started in Run.
	announcePersist *announcePersistTap

	// replayLimit throttles history replay per destination so a
	// /leave + /join cycle cannot re-trigger the fan-out repeatedly.
	replayLimit *replayLimiter

	logger *logging.Logger
	now    func() time.Time
}

// New constructs the Service: loads/creates the identity, builds the
// transport and registers configured interfaces, and registers an LXMF
// delivery destination. It does NOT start any goroutines or dial network
// peers — that happens in Run.
func New(cfg *config.Config) (*Service, error) {
	if err := os.MkdirAll(filepath.Dir(cfg.Service.IdentityPath), 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}

	rosterStore := roster.NewStore(cfg.Service.StatePath)
	r, err := roster.New(rosterStore)
	if err != nil {
		return nil, fmt.Errorf("load roster: %w", err)
	}
	hist, err := history.New(cfg.Service.HistoryPath, cfg.Replay.Count)
	if err != nil {
		return nil, fmt.Errorf("load history: %w", err)
	}
	// Group description + pins. Sited next to the roster rather than given
	// its own config key, the way the announce cache is: it is derived
	// state for one service instance, and an operator who moves state_path
	// expects the whole of that instance to move with it.
	info, err := groupinfo.New(groupInfoPath(cfg.Service.StatePath))
	if err != nil {
		return nil, fmt.Errorf("load group info: %w", err)
	}

	logFile, err := openLogFile(cfg.Service.LogPath)
	if err != nil {
		return nil, fmt.Errorf("open log: %w", err)
	}
	logger := logging.New(os.Stdout, logFile, cfg.Service.LogLevelValue)

	// Single-instance guard. Two fwdsvc processes on the same state both
	// answer to the same destination hash and both fan out every message,
	// so members get duplicates. Refuse to start if another instance
	// already holds the lock for this state_path — this catches the most
	// common cause of duplicate delivery: an orphaned process left running
	// by a restart that didn't kill the old one. flock is released on exit
	// (even a crash), so a clean restart hands off automatically. Taken
	// before touching state below.
	if err := os.MkdirAll(filepath.Dir(cfg.Service.StatePath), 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	instanceUnlock, lockErr := acquireInstanceLock(cfg.Service.StatePath + ".lock")
	if lockErr != nil {
		if errors.Is(lockErr, errInstanceHeld) {
			// lockErr carries "by PID N" when the holder's PID could be
			// read from the lockfile. The pgrep hint uses -x (exact
			// process-name match): -f also matches any wrapper shell whose
			// command line mentions fwdsvc, and killing the wrapper
			// orphans the daemon instead of stopping it.
			return nil, fmt.Errorf("another fwdsvc is already running with state_path %q (%v) — "+
				"refusing to start to avoid duplicate message delivery; stop the other instance first "+
				"(check with: pgrep -x fwdsvc)", cfg.Service.StatePath, lockErr)
		}
		logger.Warnf("single-instance lock unavailable (%v); continuing without it", lockErr)
	}

	// Auto-enroll config admins/mods as roster members. Being listed in
	// admins/mods grants command powers but NOT message delivery — the
	// forwarder only fans out to roster members. Without this, an operator
	// who locks a group and lists themselves as admin silently receives
	// nothing until they remember to /join, which is a footgun. Enrolling
	// here makes "you administer this chat" imply "you're in it."
	//
	// Idempotent: only hashes not already present are added, so existing
	// members keep their nickname/pause/role state. Added as invited so a
	// config admin who is offline isn't pruned before first contact. To
	// moderate without the message firehose, an admin uses /pause (stays a
	// member, keeps powers, receives nothing). An admin who /leaves is
	// re-enrolled on the next restart — remove them from the config for a
	// permanent opt-out.
	if n := enrollConfigRoles(r, cfg, time.Now()); n > 0 {
		logger.Infof("auto-enrolled %d config admin/mod(s) as members", n)
	}

	id, err := loadOrCreateIdentity(cfg.Service.IdentityB64, cfg.Service.IdentityPath, logger)
	if err != nil {
		return nil, err
	}

	transport := rns.NewTransport(logger)
	// Sign LINKIDENTIFY (SPEC §6.6) on every link we initiate, so
	// responders can cache our destination and route follow-up tap-back
	// reactions / replies back through us instead of inferring a target
	// from the LXMF body. Required for cross-client group reactions to
	// reach the relay rather than going direct-to-original-sender.
	transport.SetInitiatorIdentity(id)
	// Refuse SPEC §10.11 multi-segment Resources in both directions.
	//
	// fwdsvc cannot re-emit one: the send path is single-segment, so
	// accepting a multi-segment inbound means reassembling a body we
	// would then fail to relay — paying the memory for a transfer that
	// cannot reach the roster. Declining it up front is honest and
	// cheap; the sender gets a RESOURCE_RCL and stops retransmitting
	// instead of timing out.
	//
	// This restores the behaviour we had before reticulum-go v0.5.0,
	// which rejected l>1 unconditionally. The library still bounds what
	// it retains for consumers who do want multi-segment (64 MiB across
	// all links, one partial assembly per link); this simply declines
	// the feature rather than relying on those bounds.
	transport.SetMaxResourceSegments(1)
	// Persist our §4.7 destination stamp next to state.json.
	//
	// Since RNS 1.6.2 an announce without a destination stamp worth
	// DestinationCost (23.5 bits) is dropped by every upstream peer
	// before its signature is even checked, so every announce we emit
	// carries one ground to 25 bits. That grind takes seconds of every
	// core, and the library otherwise caches it only for the life of the
	// process — a restart (or a crash loop under systemd) would re-grind
	// before the first announce could leave. The stamp is a pure function
	// of our destination hash and public key, so a stored one stays valid
	// for as long as the identity does; the library re-validates it on
	// load and regenerates it if not. Installed before NewDelivery, which
	// starts the grind (PrepareDestinationStamp) and would otherwise miss
	// the store.
	rns.SetDestinationStampStore(rns.FileDestinationStampStore{Dir: destinationStampDir(cfg.Service.StatePath)})
	// buildAnnounceWithContext is the same announce body as our periodic
	// announce, but we let the caller pick the context byte so the
	// Transport can mint path-response announces (context 0x0B) on
	// demand without duplicating the appData/identity wiring.
	buildAnnounceWithContext := func(ctx byte) (*rns.Packet, error) {
		return buildDeliveryAnnounce(cfg, id, ctx)
	}
	delivery, err := lxmf.NewDelivery(transport, id, buildAnnounceWithContext)
	if err != nil {
		return nil, fmt.Errorf("register delivery: %w", err)
	}

	// Cap the §5.7.2 delivery stamp we will grind for a recipient. The
	// cost comes from element [1] of that peer's OWN announce, so it is
	// stranger-controlled, and the grind runs per message PER RECIPIENT
	// inside an outbound worker — the same amplification shape as the
	// propagation stamp (see MaxPropagationStampCost, and P2 in
	// docs/dos-security-audit.md), but on the path that fans out to the
	// whole roster rather than to one selected node.
	//
	// 16 rather than the package default (24 since the LXMF 1.3.2
	// sync), measured rather than guessed: a survey of 4096 observed
	// peers found 92% announcing cost 0, a hard mode at 8, and NOTHING
	// legitimate above 16. So this costs no reachability while cutting
	// the tail. Those timings were taken on the expanded workblock; LXMF
	// 1.3.2 grinds the non-expanded one, which is much cheaper per
	// attempt, but the cost still doubles per bit and still multiplies
	// by roster size. Costs of 100 and up (the two peers in that sample
	// announcing 254) no longer even decode: RNS 1.6.2 caps stamp costs
	// below 100 and the library reports them as an error.
	delivery.MaxStampCost = 16

	// The other direction (SPEC §5.7.2 step 3 / §5.7.4): what we require
	// of senders, and whether we act on it. Both default to off, which
	// keeps the library on its no-check path — a cost of 0 short-
	// circuits before any workblock is built, so an operator who leaves
	// this alone pays nothing for the feature existing.
	//
	// The cost set here is the same value announceStampCost publishes in
	// our announce. They MUST agree: charging a cost we never announced
	// drops senders who had no way to know, and announcing one we never
	// check is a claim we don't back.
	delivery.InboundStampCost = cfg.Service.InboundStampCost
	delivery.EnforceStamps = cfg.Service.EnforceInboundStamps

	// Store-and-forward via LXMF propagation nodes (SPEC §5.8). The
	// tracker learns nodes from their lxmf.propagation announces; the
	// sender consults it per submission, so node selection follows the
	// network live rather than being fixed at startup.
	var propNodes *propagationTracker
	if cfg.Propagation.Enabled {
		propNodes = newPropagationTracker(logger, cfg.Propagation.NodeBytes())
		transport.RegisterAnnounceHandler(propNodes)
	}

	outboundStore := newOutboundStore(outboundStorePath(cfg.Service.StatePath))
	outbound := newOutboundQueue(
		&deliverySender{
			delivery:   delivery,
			transport:  transport,
			nodes:      propNodes,
			logger:     logger,
			propSlots:  make(chan struct{}, maxConcurrentPropagationSends),
			stampSlots: make(chan struct{}, maxConcurrentStampGrinds),
		},
		outboundStore,
		logger,
	)
	if cfg.Propagation.Enabled {
		outbound.SetPropagation(
			cfg.Propagation.Mode == config.PropagationModeFallback,
			cfg.Propagation.Mode == config.PropagationModeAlways,
			cfg.Propagation.DirectAttempts,
		)
	}
	if err := outbound.Load(); err != nil {
		return nil, fmt.Errorf("load outbound queue: %w", err)
	}

	var idCache *idmap.Cache
	if ttl := time.Duration(cfg.Service.IDCacheTTL); ttl > 0 {
		idCache = idmap.New(ttl, cfg.Service.IDCacheMax)
		outbound.SetIDMap(idCache)
	}

	var dedup *dedupCache
	if w := cfg.Service.DedupWindow.Std(); w > 0 {
		dedup = newDedupCache(w, dedupMaxEntries)
	}

	svc := &Service{
		cfg:            cfg,
		identity:       id,
		transport:      transport,
		delivery:       delivery,
		roster:         r,
		history:        hist,
		info:           info,
		outbound:       outbound,
		idmap:          idCache,
		dedup:          dedup,
		instanceUnlock: instanceUnlock,
		replayLimit:    newReplayLimiter(),
		logger:         logger,
		now:            time.Now,
	}
	svc.dispatcher = &commands.Dispatcher{
		Cfg:                 cfg,
		Roster:              r,
		Info:                info,
		Announce:            svc.announceNow,
		PathLookup:          svc.pathLookup,
		OnJoin:              svc.onJoin,
		OnAdminAdd:          svc.onAdminAdd,
		LookupAnnouncedName: svc.lookupAnnouncedName,
		// MaxReplyContentBytes intentionally left at 0 (unlimited) — see
		// replyContentBudget docstring. Delivery.Send routes oversize
		// replies through Link automatically, so /users etc. return the
		// full list regardless of roster size.
		MaxReplyContentBytes: 0,
		OverflowLog:          logger.Printf,
	}

	delivery.OnMessage = svc.onLXMFReceived
	delivery.OnError = func(err error) { logger.Infof("inbound: %v", err) }

	transport.RegisterAnnounceHandler(&announceTap{svc: svc})

	// Persist the announce cache so a service restart can reach every
	// previously-known peer immediately, instead of waiting up to one
	// AnnounceInterval (10 min default) for them to re-announce. The
	// store is loaded eagerly here; the persist tap runs on every
	// inbound verified announce thereafter.
	announceStore := newAnnounceStore(announceStorePath(cfg.Service.StatePath))
	if entries, dropped, err := announceStore.load(svc.now()); err != nil {
		logger.Warnf("announce cache load: %v (continuing with empty cache)", err)
	} else {
		for _, e := range entries {
			transport.Restore(e)
		}
		if len(entries) > 0 || dropped > 0 {
			logger.Infof("announce cache restored: %d entries (dropped %d stale > %s)",
				len(entries), dropped, announceStoreMaxAge)
		}
	}
	svc.announcePersist = newAnnouncePersistTap(transport, announceStore, logger)
	transport.RegisterAnnounceHandler(svc.announcePersist)

	return svc, nil
}

// Run starts everything: dial configured interfaces, start the transport
// dispatcher, periodic announce, and prune ticker. Blocks until ctx is
// cancelled.
func (s *Service) Run(ctx context.Context) error {
	// Release the single-instance lock on shutdown. The OS also drops the
	// flock when the process exits, so this is just prompt cleanup for a
	// graceful stop (lets a supervised restart re-acquire without waiting).
	if s.instanceUnlock != nil {
		defer s.instanceUnlock()
	}

	for _, iface := range s.cfg.Interfaces {
		if err := s.dialInterface(iface); err != nil {
			s.logger.Errorf("interface %s %s: %v", iface.Type, iface.Addr, err)
			// Best-effort: continue with the interfaces that did connect.
		}
	}

	s.logger.Infof("service identity hash: %s", s.identity.HexHash())
	s.logger.Infof("delivery destination : %s", hex.EncodeToString(s.delivery.Hash()))
	s.logger.Infof("display name        : %s", s.cfg.Service.DisplayName)
	s.logger.Infof("locked (invite-only): %v", s.cfg.Service.Locked)
	if s.cfg.Service.InboundStampCost > 0 {
		s.logger.Infof("inbound stamps      : cost=%d enforce=%v",
			s.cfg.Service.InboundStampCost, s.cfg.Service.EnforceInboundStamps)
	} else {
		s.logger.Infof("inbound stamps      : none required (announcing no stamp_cost)")
	}
	s.logger.Infof("roster size         : %d", len(s.roster.Hashes()))
	s.logger.Infof("history size        : %d", s.history.Len())
	s.logger.Infof("pinned messages     : %d", s.info.PinCount())
	// /setinfo sized the description against the display name in force at
	// the time; an operator can lengthen display_name or flip `locked` at
	// any restart, after which the stored description no longer fits. The
	// reply still delivers — it just goes over a Link, so every stranger's
	// /info costs a link setup — so this warns rather than refusing to
	// start, and says exactly how much to cut.
	if over := s.dispatcher.InfoOverflow(s.info.Info()); over > 0 && s.info.Info() != "" {
		s.logger.Warnf("config warning: the group description makes /info %d bytes too long for one packet with this display_name; non-members' /info will go over a Link until it is shortened (/setinfo)", over)
	}
	if s.cfg.Propagation.Enabled {
		node := "auto-discover"
		if s.cfg.Propagation.Node != "" {
			node = s.cfg.Propagation.Node
		}
		s.logger.Infof("propagation         : mode=%s node=%s", s.cfg.Propagation.Mode, node)
		if s.cfg.Propagation.Mode == config.PropagationModeFallback {
			// Make the split budget auditable from the log: the shorter
			// direct budget applies only while a node is available; with
			// none known, the full budget protects the message.
			s.logger.Infof("propagation         : direct_attempts=%d while a node is available (else %d)",
				s.cfg.Propagation.DirectAttempts, maxDeliveryAttempts)
		}
	}

	tCtx, tCancel := context.WithCancel(ctx)
	defer tCancel()

	go s.transport.Run(tCtx)
	go s.transport.AnnouncePeriodically(tCtx, s.cfg.Service.AnnounceInterval.Std(), s.buildAnnounce)
	// Announce-cache persistence runs off the dispatcher: OnAnnounce only
	// kicks this loop, which debounces bursts into one snapshot write.
	go s.announcePersist.run(tCtx)
	// Roster announce-timestamp updates are likewise deferred off the
	// dispatcher (roster.deferPersistLocked) and flushed here.
	go s.runRosterFlusher(tCtx)
	// RunLinkSweeper closes idle outbound links and emits KEEPALIVE on
	// active ones so the responder doesn't tear them down for inactivity.
	go s.transport.RunLinkSweeper(tCtx)
	// OutboundQueue.Run drains the persisted outbound message queue —
	// retries up to maxDeliveryAttempts with deliveryRetryWait backoff,
	// path-request defer for unknown recipients. Sequential by design
	// (half-duplex collision resilience).
	go s.outbound.Run(tCtx)

	// A pinned propagation node we haven't heard from (fresh state dir,
	// or the announce cache aged out) can't be linked to until its
	// announce arrives. Ask for it proactively so the first fallback
	// submission doesn't have to eat a retry to trigger the request.
	if s.cfg.Propagation.Enabled {
		if pinned := s.cfg.Propagation.NodeBytes(); pinned != nil && s.transport.Recall(pinned) == nil {
			if err := s.transport.RequestPath(pinned); err != nil {
				s.logger.Warnf("propagation: path request for pinned node: %v", err)
			}
		}
	}

	s.logger.Infof("outbound queue depth   : %d", s.outbound.pendingCount())

	pruneTicker := time.NewTicker(s.cfg.Service.PruneInterval.Std())
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Infof("shutting down")
			return nil
		case t := <-pruneTicker.C:
			s.runPrune(t)
		}
	}
}

func (s *Service) dialInterface(iface config.InterfaceConfig) error {
	switch iface.Type {
	case "tcp_client":
		client, err := rns.DialReconnectingTCP(iface.Addr, iface.Timeout.Std(), s.logger)
		if err != nil {
			return err
		}
		s.transport.AddInterface(client)
		s.logger.Infof("interface tcp_client connected: %s", iface.Addr)
		return nil
	default:
		return fmt.Errorf("unsupported interface type %q", iface.Type)
	}
}

// announceStampCost is the §5.7.2 cost published in app_data element
// [1] — "you must do this much proof-of-work to message me" (SPEC
// §4.3 / §5.7.4).
//
// nil means the element is announced as msgpack nil, which every peer
// reads as "no stamp required". That is the default, and it is not the
// same as announcing 0: rns.EncodeLXMFAppData takes a pointer precisely
// so "unset" and "explicitly zero" stay distinguishable on the wire.
func announceStampCost(cfg *config.Config) *int {
	if cfg.Service.InboundStampCost <= 0 {
		return nil
	}
	cost := cfg.Service.InboundStampCost
	return &cost
}

func (s *Service) buildAnnounce() (*rns.Packet, error) {
	return buildDeliveryAnnounce(s.cfg, s.identity, rns.ContextNone)
}

// buildDeliveryAnnounce builds our lxmf.delivery announce with the given
// context byte (rns.ContextNone periodic, rns.ContextPathResponse when
// answering a §7.2 path request).
//
// It goes through lxmf.BuildDeliveryAnnounce rather than rns.BuildAnnounce
// so the §4.7 trailer declares lxmf.DeliveryLinkCost (3.25). NewDelivery
// registers our destination requiring exactly that cost of inbound link
// requests (SPEC §6.1.1); a plain rns.BuildAnnounce would declare LRCost
// (12.5) instead, so peers would grind ~9 bits more than we ask for
// every link they open to us. Announce and responder must agree — an
// announced cost below what the responder enforces gets link requests
// refused outright.
func buildDeliveryAnnounce(cfg *config.Config, id *rns.Identity, ctx byte) (*rns.Packet, error) {
	appData, err := rns.EncodeLXMFAppData([]byte(cfg.Service.DisplayName), announceStampCost(cfg))
	if err != nil {
		return nil, err
	}
	return lxmf.BuildDeliveryAnnounce(id, appData, ctx)
}

// destinationStampDir is where our §4.7 destination stamp is persisted:
// a stamps/ directory beside state.json, like announces.json and
// outbound.json. No new config knob.
func destinationStampDir(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "stamps")
}

// onJoin is the /join post-action hook — fires the join catch-up (history
// replay, then pins) for the newly-joined user.
//
// The old `if Replay.Count > 0` gate lived here; it now lives inside
// sendJoinCatchup, which has to weigh the pin list as well. A group that
// runs with replay disabled still wants its pins delivered.
func (s *Service) onJoin(senderHex string) {
	bytes, err := hex.DecodeString(senderHex)
	if err != nil || len(bytes) != 16 {
		return
	}
	go s.sendJoinCatchup(bytes, s.now())
}

// enrollConfigRoles adds every config admin/mod not already in the roster
// as an invited member, returning how many were newly enrolled. Being an
// admin/mod grants command powers but not message delivery (the forwarder
// only fans out to roster members), so without this an operator who locks
// a group and lists themselves as admin would silently receive nothing.
// Idempotent — hashes already in the roster are left untouched. Config
// hashes are already validated as 16-byte hex by config.Load, so the
// decode/length guards here are purely defensive. Extracted from New for
// testability.
func enrollConfigRoles(r *roster.Roster, cfg *config.Config, now time.Time) int {
	enrolled := 0
	for _, h := range append(append([]string(nil), cfg.Admins...), cfg.Mods...) {
		hb, err := hex.DecodeString(h)
		if err != nil || len(hb) != 16 {
			continue
		}
		if r.Has(hb) {
			continue
		}
		if _, err := r.AddInvited(hb, now); err != nil {
			continue
		}
		enrolled++
	}
	return enrolled
}

// onAdminAdd is the /adduser post-action hook. The added user is not the
// command sender, so unlike /join we can't rely on the dispatcher's reply
// to reach them — we enqueue a welcome directly to their hash and fire
// replay-on-join. The welcome is enqueued first (the outbound queue is
// sequential) so it lands ahead of the replay backlog. If we have no path
// for them yet, the outbound queue path-requests and delivers when they
// next surface.
func (s *Service) onAdminAdd(addedHex string) {
	bytes, err := hex.DecodeString(addedHex)
	if err != nil || len(bytes) != 16 {
		return
	}
	welcome := fmt.Sprintf("You've been added to %s. Send /? for help, /leave to exit.",
		s.cfg.Service.DisplayName)
	s.outbound.Enqueue(bytes, []byte(welcome))
	go s.sendJoinCatchup(bytes, s.now())
}

// lookupAnnouncedName returns the announced display name for a peer
// from their most recent verified announce, or "" if no announce has
// been heard or the announce carried no display name. Called by the
// commands dispatcher to default a fresh /join'er's nickname to their
// announced name. Decoding errors collapse to "" (the caller treats
// empty as "no default available").
func (s *Service) lookupAnnouncedName(hashBytes []byte) string {
	if len(hashBytes) != rns.IdentityHashLen {
		return ""
	}
	known := s.transport.Recall(hashBytes)
	if known == nil || len(known.AppData) == 0 {
		return ""
	}
	name, err := rns.DecodeLXMFAppDataDisplayName(known.AppData)
	if err != nil || len(name) == 0 {
		return ""
	}
	return string(name)
}

// pathLookup is the /path hook — translates the dispatcher's hex
// dest_hash into a snapshot of what the transport actually knows about
// reaching that destination: cached announce, hop count, multi-hop
// next-hop transport_id, and whether an Active Link is currently open.
// Returns PathInfo{Known:false} for any hex that fails to decode or for
// a destination we've never seen announced.
func (s *Service) pathLookup(destHashHex string) commands.PathInfo {
	destHash, err := hex.DecodeString(destHashHex)
	if err != nil || len(destHash) != 16 {
		return commands.PathInfo{}
	}
	known := s.transport.Recall(destHash)
	if known == nil {
		return commands.PathInfo{}
	}
	info := commands.PathInfo{
		Known:    true,
		LastSeen: known.LastSeen,
		Hops:     int(known.Hops),
	}
	if len(known.TransportID) == 16 {
		info.NextHopHex = hex.EncodeToString(known.TransportID)
	}
	if s.transport.LinkManager().ActiveTo(destHash) != nil {
		info.LinkActive = true
	}
	return info
}

// announceNow is the /announce hook — builds a fresh announce and
// broadcasts it on every interface immediately. Logs the action so an
// operator watching the log can correlate.
func (s *Service) announceNow() error {
	pkt, err := s.buildAnnounce()
	if err != nil {
		return fmt.Errorf("build: %w", err)
	}
	s.logger.Infof("on-demand /announce")
	return s.transport.Broadcast(pkt)
}

func (s *Service) runPrune(now time.Time) {
	pruned, err := s.roster.Prune(now, s.cfg.Service.PruneAfter.Std(), s.cfg.Service.PruneSilentAfter.Std())
	if err != nil {
		s.logger.Warnf("prune error: %v", err)
		return
	}
	if len(pruned) > 0 {
		s.logger.Infof("pruned %d inactive user(s)", len(pruned))
	}
}

// loadOrCreateIdentity resolves the service identity from one of three
// sources, in priority order:
//
//  1. service.identity_b64 in the config — base64-encoded backup of the
//     64-byte raw identity. When set, the on-disk file at identityPath
//     is ignored and not written to. Lets an operator keep the identity
//     in the same config file they back up before a reinstall.
//  2. The binary file at identityPath, if it exists.
//  3. Generate a fresh identity and save it to identityPath. Also
//     writes a sibling identity.b64.txt with the base64 form so the
//     operator can copy the value into service.identity_b64 to make
//     the config the single backup target. The b64 path is logged
//     prominently so the recommendation is visible on first run.
func loadOrCreateIdentity(b64 string, identityPath string, logger *logging.Logger) (*rns.Identity, error) {
	if b64 = strings.TrimSpace(b64); b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("service.identity_b64: not valid base64: %w", err)
		}
		id, err := rns.IdentityFromPrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("service.identity_b64: %w", err)
		}
		logger.Infof("identity loaded from config (identity_b64); ignoring %s", identityPath)
		return id, nil
	}
	if _, err := os.Stat(identityPath); err == nil {
		return rns.IdentityFromFile(identityPath)
	}
	id, err := rns.NewIdentity()
	if err != nil {
		return nil, err
	}
	if err := id.Save(identityPath); err != nil {
		return nil, fmt.Errorf("save new identity: %w", err)
	}
	backupPath := identityPath + ".b64.txt"
	encoded := base64.StdEncoding.EncodeToString(id.PrivateKey())
	if err := writeIdentityBackup(backupPath, encoded); err != nil {
		// Backup file failed to write but the identity is safe on disk
		// at identityPath. Log loudly and continue — better to keep the
		// daemon running than to fail startup over a backup-file write.
		logger.Warnf("could not write identity backup to %s: %v", backupPath, err)
		logger.Warnf("copy the contents of %s manually to back up your identity", identityPath)
	} else {
		logger.Infof("created new identity at %s", identityPath)
		logger.Warnf("BACKUP: identity also written to %s as base64", backupPath)
		logger.Warnf("BACKUP: copy that value into your config under [service] identity_b64 = \"...\"")
		logger.Warnf("BACKUP: so the identity survives losing the data dir at %s", filepath.Dir(identityPath))
	}
	return id, nil
}

// writeIdentityBackup writes the base64 form of the identity (with a
// trailing newline) to path with mode 0600. Atomic via tempfile rename
// in the same dir so a crash mid-write can't leave a partial file.
func writeIdentityBackup(path, b64 string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".identity-backup-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.WriteString(b64 + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// announceTap updates a roster member's last_announce_at on every announce
// for the lxmf.delivery aspect. Announces alone do NOT auto-add a user;
// only an LXMF message does (per the user's "join by sending a message"
// rule).
type announceTap struct {
	svc *Service
}

var lxmfDeliveryNameHash = rns.NameHash(lxmf.FullName())

func (t *announceTap) AspectMatch(nameHash []byte) bool {
	return bytes.Equal(nameHash, lxmfDeliveryNameHash)
}

func (t *announceTap) OnAnnounce(a *rns.Announce) {
	// Stamp the announce's own SIGNED emission time (from random_hash), not
	// our receive time. A transport node may replay a cached announce (path
	// response, retransmit) long after the announcer is gone; that replay is
	// validly signed but carries its original, old timestamp. Recording it
	// as "now" would keep a long-dead identity looking active forever and
	// defeat Prune. EmittedAt is inside signed_data, so it can't be forged.
	// Clamp to now so a future-dated (clock-skewed) announce can't push the
	// timestamp ahead of real time; UpdateLastAnnounce itself is monotonic.
	now := t.svc.now()
	at := now
	if emitted, err := a.EmittedAt(); err == nil && !emitted.After(now) {
		at = emitted
	}
	if err := t.svc.roster.UpdateLastAnnounce(a.DestHash, at); err != nil {
		t.svc.logger.Warnf("announce update: %v", err)
	}
	t.maybeAdoptAnnouncedNickname(a)
}

// maybeAdoptAnnouncedNickname pulls the announced display name into the
// roster as a nickname iff the user is a member with no nickname set.
// Mirrors the /join-time default but applies it on every subsequent
// announce too, so a member who joined before their first announce was
// heard (or whose nickname was cleared) will pick up their display name
// the next time they announce. A user who already has a nickname keeps
// it — /nick is authoritative; announce-derived names never overwrite.
func (t *announceTap) maybeAdoptAnnouncedNickname(a *rns.Announce) {
	hashHex := hex.EncodeToString(a.DestHash)
	u, ok := t.svc.roster.Get(hashHex)
	if !ok || u.Nickname != "" {
		return
	}
	name, err := rns.DecodeLXMFAppDataDisplayName(a.AppData)
	if err != nil || len(name) == 0 {
		return
	}
	sanitized := commands.SanitizeNickname(string(name))
	if sanitized == "" {
		return
	}
	if err := t.svc.roster.SetNickname(hashHex, sanitized); err != nil {
		t.svc.logger.Warnf("nick from announce: set %s for %s: %v", sanitized, hashHex[:8], err)
		return
	}
	t.svc.logger.Infof("nick from announce: adopted %q for %s", sanitized, hashHex[:8])
}

// openLogFile opens the optional log_path file, or returns nil when none is
// configured. Stdout is always written by the logger itself so operators
// running fwdsvc in the foreground, or under systemd, keep seeing output;
// this file is an additional copy. It is opened in append mode (mode
// 0600 — log lines may include user dest_hashes) and the handle leaks
// intentionally (its lifetime is the process). On any open error the
// caller decides whether to fail startup.
func openLogFile(logPath string) (io.Writer, error) {
	if logPath == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// Compile-time guard: announceTap implements rns.AnnounceHandler.
var _ rns.AnnounceHandler = (*announceTap)(nil)

// errSenderUnknown is surfaced from inbound when the LXMF source hasn't
// announced yet. We can't reply to them either, so the message is dropped.
var errSenderUnknown = errors.New("sender hasn't announced yet")

// rosterFlushInterval is how often deferred roster changes (announce
// timestamps, written from the packet dispatcher) reach disk. Announce
// traffic on a busy hub is continuous, so a full whole-roster marshal
// per announce was blocking inbound packet processing; batching them
// costs nothing because the data only drives multi-week prune windows.
const rosterFlushInterval = 30 * time.Second

// runRosterFlusher writes deferred roster state on a timer and once
// more at shutdown, so a graceful stop never loses announce timestamps.
func (s *Service) runRosterFlusher(ctx context.Context) {
	ticker := time.NewTicker(rosterFlushInterval)
	defer ticker.Stop()
	s.pinRosterDestinations()
	for {
		select {
		case <-ctx.Done():
			if err := s.roster.Flush(); err != nil {
				s.logger.Errorf("roster flush on shutdown: %v", err)
			}
			return
		case <-ticker.C:
			if err := s.roster.Flush(); err != nil {
				s.logger.Errorf("roster flush: %v", err)
			}
			s.pinRosterDestinations()
		}
	}
}

// pinRosterDestinations protects roster members from announce-cache
// eviction.
//
// The cache evicts the oldest entry when full, which on a busy hub
// means strangers' announce churn can evict a member we actually serve
// — 7,606 announcing peers were observed against 4,096 slots. A member
// whose key we have dropped cannot be signature-verified, so their next
// message is discarded while their client shows a delivery proof and
// no reply.
//
// The pin lasts exactly as long as membership: the FULL set is
// re-asserted on each pass, so anyone removed by /leave, /kick or the
// prune sweep is released on the next tick without needing every
// mutation site to remember to unpin. Bounded by the roster, which
// max_members bounds in turn; if it ever exceeded the cache the
// transport falls back to plain oldest-first eviction rather than
// wedging.
func (s *Service) pinRosterDestinations() {
	hashes := s.roster.Hashes()
	pins := make([][]byte, 0, len(hashes))
	for _, h := range hashes {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != 16 {
			continue
		}
		pins = append(pins, raw)
	}
	s.transport.PinDestinations(pins)
}
