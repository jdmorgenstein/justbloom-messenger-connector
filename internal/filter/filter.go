// Package filter is the direct-chat rule (T120 edge cases 9.1). A thread is
// kept only when all hold:
//
//   - its type is ONE_TO_ONE (1), TINCAN_ONE_TO_ONE (7),
//     TINCAN_ONE_TO_ONE_DISAPPEARING (13) or ENCRYPTED_OVER_WA_ONE_TO_ONE (15);
//   - the other side is a person, not a Page, a business or Meta AI;
//   - it is not the chat with oneself;
//   - its folder is the inbox or the archive: never message requests or spam.
//
// An encrypted message request is held, not kept (Held): Meta does not send it
// again, so it waits in the vault until it is accepted (T120 "Message requests").
//
// Everything else (groups, encrypted groups, rooms, marketplace, page
// follow-ups, community types, AI_BOT, CARRIER_MESSAGING_ONE_TO_ONE SMS
// threads, unknown types, folders and peers) is dropped before anything is
// queued, stored or logged.
package filter

import "github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"

// Keep reports whether a thread is a direct chat to import. selfID is the
// signed-in account's Facebook id; while it is unknown nothing is kept,
// because the chat with oneself cannot be told apart.
func Keep(t provider.Thread, selfID string) bool {
	return oneToOne(t, selfID) && (t.Folder == provider.FolderInbox || t.Folder == provider.FolderArchive)
}

// Held reports whether a thread is an encrypted message request of a direct
// chat: what Meta sends of it is held until she accepts it, and shown to nobody.
func Held(t provider.Thread, selfID string) bool {
	return oneToOne(t, selfID) && t.Folder == provider.FolderRequests && (t.Encrypted || t.Type == provider.ThreadEncryptedOverWAOneToOne)
}

// oneToOne is the rule without the folder.
func oneToOne(t provider.Thread, selfID string) bool {
	switch t.Type {
	case provider.ThreadOneToOne,
		provider.ThreadTincanOneToOne,
		provider.ThreadTincanOneToOneDisappearing,
		provider.ThreadEncryptedOverWAOneToOne:
	default:
		return false
	}
	if t.PeerKind != provider.PeerPerson {
		return false
	}
	return selfID != "" && t.PeerID != "" && t.PeerID != selfID
}
