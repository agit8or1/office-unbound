<?php
/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Office Unbound groupware reader (contract v1, docs/design/design-system.md "Portal"): the signed-in person's calendar window and the
 * mail items that need their attention, for the user portal's dashboard.
 *
 * GET /web/ou-summary.php?from=<ISO 8601>&to=<ISO 8601>, Authorization: Bearer <access token for the audience ou-webmail>
 *
 * Read-only. It logs on with the CALLER'S OWN token (gromox zcore mapi_logon_token checks signature, issuer, audience, expiry and email:
 * blueprints/build/gromox/patches/0001-authmgr-bearer-claims.patch), so it can only ever open that person's own mailbox. There is no
 * service account, no session, no cookie and no write call. The portal obtains the token by token exchange (ADR-0023).
 */
declare(strict_types=1);

const OU_MAX_WINDOW = 32 * 86400;   // seconds; the portal asks for 8 days
const OU_MAX_EVENTS = 200;
const OU_MAX_ATTENTION = 100;
const OU_ATTENTION_DAYS = 14;

/** @param array<string, mixed> $body */
function ou_out(int $code, array $body): never {
	http_response_code($code);
	header('Content-Type: application/json');
	header('Cache-Control: no-store');
	header('X-Content-Type-Options: nosniff');
	header("Content-Security-Policy: default-src 'none'; sandbox");
	echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
	exit;
}

function ou_time(?string $v): ?int {
	if (!is_string($v) || strlen($v) > 40 || !preg_match('/(Z|[+-]\d\d:?\d\d)$/', $v)) {
		return null;                                       // an offset is required: a floating time is ambiguous
	}
	$t = strtotime($v);
	return $t === false ? null : $t;
}

function ou_iso(int $t): string {
	return gmdate('Y-m-d\TH:i:s+00:00', $t);
}

/** The email claim of the token (its signature was checked by gromox when the logon succeeded; nothing is trusted before that). */
function ou_token_email(string $tok): string {
	$parts = explode('.', $tok);
	$claims = json_decode((string) base64_decode(strtr($parts[1] ?? '', '-_', '+/'), true), true);
	return is_array($claims) && is_string($claims['email'] ?? null) ? strtolower($claims['email']) : '';
}

/** Meeting services whose links become the dashboard's Join button; any host under the person's own mail domain counts too. */
const OU_MEETING_HOSTS = ['teams.microsoft.com', 'teams.live.com', 'zoom.us', 'meet.google.com', 'webex.com', 'meet.jit.si', 'whereby.com',
	'gotomeeting.com', 'meet.goto.com', 'chime.aws', 'bluejeans.com'];
const OU_BODY_SCAN = 32768;   // bytes of the body searched for a link

/**
 * The first https link to a meeting service in the location, else in the body (plain text), or null. Only a known meeting host (or the
 * person's own domain) is accepted, so an arbitrary link in an invitation never becomes a Join button; the portal again accepts https only.
 */
function ou_join_url(string $location, string $body, string $ownDomain): ?string {
	foreach ([$location, substr($body, 0, OU_BODY_SCAN)] as $text) {
		if (!preg_match_all('~https://[^\s<>"\'()\[\]{}|\\^`]+~i', $text, $mm)) {
			continue;
		}
		foreach ($mm[0] as $u) {
			$u = rtrim($u, '.,;:!?*');
			if (strlen($u) > 500) {
				continue;
			}
			$parts = parse_url($u);
			$host = strtolower((string) ($parts['host'] ?? ''));
			if ($host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['port']) && $parts['port'] !== 443) {
				continue;
			}
			$hosts = $ownDomain !== '' ? [...OU_MEETING_HOSTS, $ownDomain] : OU_MEETING_HOSTS;
			foreach ($hosts as $h) {
				if ($host === $h || str_ends_with($host, '.' . $h)) {
					return $u;
				}
			}
		}
	}
	return null;
}

function ou_str(mixed $v, int $n): string {
	return is_string($v) ? mb_substr(trim($v), 0, $n) : '';
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
	ou_out(405, ['error' => 'method_not_allowed']);
}
$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!preg_match('/^Bearer ([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)$/', $auth, $m) || strlen($m[1]) > 16384) {
	ou_out(401, ['error' => 'bearer_token_required']);
}
$token = $m[1];
$from = ou_time($_GET['from'] ?? null);
$to = ou_time($_GET['to'] ?? null);
if ($from === null || $to === null || $to <= $from || $to - $from > OU_MAX_WINDOW) {
	ou_out(400, ['error' => 'bad_window']);
}

define('UMAPI_PATH', '/usr/share/php-mapi/');
require_once UMAPI_PATH . 'bootstrap.php';

try {
	$session = mapi_logon_token($token);
}
catch (Throwable) {
	$session = false;
}
if ($session === false) {
	ou_out(401, ['error' => 'logon_refused']);
}

try {
	$store = null;
	foreach (mapi_table_queryallrows(mapi_getmsgstorestable($session), [PR_ENTRYID, PR_DEFAULT_STORE]) as $row) {
		if (!empty($row[PR_DEFAULT_STORE])) {
			$store = mapi_openmsgstore($session, $row[PR_ENTRYID]);
		}
	}
	if ($store === null || $store === false) {                // mapi_openmsgstore() returns false when the store cannot be opened
		ou_out(404, ['error' => 'no_mailbox']);
	}
	$inbox = mapi_msgstore_getreceivefolder($store);
	$root = mapi_msgstore_openentry($store);
	$rootProps = mapi_getprops($root, [PR_IPM_APPOINTMENT_ENTRYID]);
	$inboxProps = mapi_getprops($inbox, [PR_CONTENT_UNREAD]);

	$p = getPropIdsFromStrings($store, [
		"entryid" => PR_ENTRYID, "parent_entryid" => PR_PARENT_ENTRYID, "message_class" => PR_MESSAGE_CLASS, "icon_index" => PR_ICON_INDEX,
		"subject" => PR_SUBJECT, "display_to" => PR_DISPLAY_TO, "importance" => PR_IMPORTANCE, "sensitivity" => PR_SENSITIVITY,
		"startdate" => "PT_SYSTIME:PSETID_Appointment:" . PidLidAppointmentStartWhole,
		"duedate" => "PT_SYSTIME:PSETID_Appointment:" . PidLidAppointmentEndWhole,
		"recurring" => "PT_BOOLEAN:PSETID_Appointment:" . PidLidRecurring,
		"recurring_data" => "PT_BINARY:PSETID_Appointment:" . PidLidAppointmentRecur,
		"busystatus" => "PT_LONG:PSETID_Appointment:" . PidLidBusyStatus,
		"alldayevent" => "PT_BOOLEAN:PSETID_Appointment:" . PidLidAppointmentSubType,
		"private" => "PT_BOOLEAN:PSETID_Common:" . PidLidPrivate,
		"meeting" => "PT_LONG:PSETID_Appointment:" . PidLidAppointmentStateFlags,
		"startdate_recurring" => "PT_SYSTIME:PSETID_Appointment:" . PidLidClipStart,
		"enddate_recurring" => "PT_SYSTIME:PSETID_Appointment:" . PidLidClipEnd,
		"recurring_pattern" => "PT_STRING8:PSETID_Appointment:" . PidLidRecurrencePattern,
		"location" => "PT_STRING8:PSETID_Appointment:" . PidLidLocation,
		"duration" => "PT_LONG:PSETID_Appointment:" . PidLidAppointmentDuration,
		"responsestatus" => "PT_LONG:PSETID_Appointment:0x8218",
		"reminder" => "PT_BOOLEAN:PSETID_Common:" . PidLidReminderSet,
		"reminder_minutes" => "PT_LONG:PSETID_Common:" . PidLidReminderDelta,
		"recurrencetype" => "PT_LONG:PSETID_Appointment:0x8231",
		"contacts" => "PT_MV_STRING8:PSETID_Common:0x853a",
		"contacts_string" => "PT_STRING8:PSETID_Common:0x8586",
		"categories" => "PT_MV_STRING8:PS_PUBLIC_STRINGS:Keywords",
		"reminder_time" => "PT_SYSTIME:PSETID_Common:" . PidLidReminderTime,
		"commonstart" => "PT_SYSTIME:PSETID_Common:0x8516",
		"commonend" => "PT_SYSTIME:PSETID_Common:0x8517",
		"basedate" => "PT_SYSTIME:PSETID_Appointment:" . PidLidExceptionReplaceTime,
		"timezone_data" => "PT_BINARY:PSETID_Appointment:" . PidLidTimeZoneStruct,
		"timezone" => "PT_STRING8:PSETID_Appointment:" . PidLidTimeZoneDescription,
		"flagdueby" => "PT_SYSTIME:PSETID_Common:" . PidLidReminderSignalTime,
		"side_effects" => "PT_LONG:PSETID_Common:0x8510",
		"hideattachments" => "PT_BOOLEAN:PSETID_Common:" . PidLidSmartNoAttach,
		"tzdefstart" => "PT_BINARY:PSETID_Appointment:" . PidLidAppointmentTimeZoneDefinitionStartDisplay,
		"tzdefend" => "PT_BINARY:PSETID_Appointment:" . PidLidAppointmentTimeZoneDefinitionEndDisplay,
		"tzdefrecur" => "PT_BINARY:PSETID_Appointment:" . PidLidAppointmentTimeZoneDefinitionRecur,
		"organizer" => PR_SENT_REPRESENTING_NAME,
		"taskdue" => "PT_SYSTIME:PSETID_Task:" . PidLidTaskDueDate,
	]);

	// ---- calendar: the same restriction grommunio-web's calendar uses (in range, or recurring with a clip range touching it)
	$events = [];
	if (!empty($rootProps[PR_IPM_APPOINTMENT_ENTRYID])) {
		$cal = mapi_msgstore_openentry($store, $rootProps[PR_IPM_APPOINTMENT_ENTRYID]);
		$table = mapi_folder_getcontentstable($cal, MAPI_DEFERRED_ERRORS);
		mapi_table_restrict($table, [RES_OR, [
			[RES_AND, [
				[RES_PROPERTY, [RELOP => RELOP_GT, ULPROPTAG => $p["duedate"], VALUE => $from]],
				[RES_PROPERTY, [RELOP => RELOP_LT, ULPROPTAG => $p["startdate"], VALUE => $to]],
			]],
			[RES_AND, [
				[RES_PROPERTY, [RELOP => RELOP_EQ, ULPROPTAG => $p["recurring"], VALUE => true]],
				[RES_PROPERTY, [RELOP => RELOP_GT, ULPROPTAG => $p["enddate_recurring"], VALUE => $from - 86400]],
				[RES_PROPERTY, [RELOP => RELOP_LT, ULPROPTAG => $p["startdate_recurring"], VALUE => $to + 86400]],
			]],
		]], TBL_BATCH);
		$occurrences = [];
		foreach (mapi_table_queryrows($table, array_values($p), 0, 2 * OU_MAX_EVENTS) as $row) {
			if (empty($row[$p["recurring"]])) {
				$occurrences[] = $row;
				continue;
			}
			try {
				$r = new Recurrence($store, $row, $p);
				foreach ($r->getItems($from, $to) as $occ) {
					$occurrences[] = $occ;
				}
			}
			catch (Throwable) {
				continue;                                  // an unreadable recurrence is left out, never guessed
			}
		}
		usort($occurrences, fn ($a, $b) => ($a[$p["startdate"]] ?? 0) <=> ($b[$p["startdate"]] ?? 0));
		$attendees = [];
		$joins = [];
		$email = ou_token_email($token);
		$ownDomain = str_contains($email, '@') ? substr($email, strrpos($email, '@') + 1) : '';
		foreach (array_slice($occurrences, 0, OU_MAX_EVENTS) as $e) {
			$start = $e[$p["startdate"]] ?? null;
			$end = $e[$p["duedate"]] ?? null;
			if (!is_int($start) || !is_int($end) || $end < $start) {
				continue;
			}
			$eid = $e[$p["entryid"]] ?? '';
			if (!isset($attendees[$eid])) {
				$names = [];
				$body = '';
				try {
					$msg = mapi_msgstore_openentry($store, $eid);
					$bp = mapi_getprops($msg, [PR_BODY]);
					$body = is_string($bp[PR_BODY] ?? null) ? $bp[PR_BODY] : '';
					foreach (mapi_table_queryallrows(mapi_message_getrecipienttable($msg), [PR_DISPLAY_NAME, PR_RECIPIENT_FLAGS]) as $rc) {
						if ((($rc[PR_RECIPIENT_FLAGS] ?? 0) & recipOrganizer) === 0 && ou_str($rc[PR_DISPLAY_NAME] ?? '', 80) !== '') {
							$names[] = ou_str($rc[PR_DISPLAY_NAME], 80);
						}
					}
				}
				catch (Throwable) {
				}
				$attendees[$eid] = array_slice($names, 0, 50);
				$joins[$eid] = ou_join_url((string) ($e[$p["location"]] ?? ''), $body, $ownDomain);
			}
			// PidLidAppointmentStateFlags: asfMeeting 1, asfReceived 2. Not received = the person's own appointment or a meeting they organise.
			$state = (int) ($e[$p["meeting"]] ?? 0);
			$resp = ($state & 2) === 0 ? 'organizer'
				: ([2 => 'tentative', 3 => 'accepted', 4 => 'declined'][$e[$p["responsestatus"]] ?? 0] ?? 'none');
			$events[] = [
				"subject" => ou_str($e[$p["subject"]] ?? '', 200),
				"start" => ou_iso($start), "end" => ou_iso($end), "all_day" => !empty($e[$p["alldayevent"]]),
				"location" => ou_str($e[$p["location"]] ?? '', 120), "organizer" => ou_str($e[$p["organizer"]] ?? '', 80),
				"attendees" => $attendees[$eid], "join_url" => $joins[$eid], "response" => $resp,
				"busy" => [0 => 'free', 1 => 'tentative', 2 => 'busy', 3 => 'oof', 4 => 'elsewhere'][$e[$p["busystatus"]] ?? 2] ?? 'busy',
			];
		}
	}

	// ---- mail that needs attention: meeting requests, flagged mail, important unread mail of the last 14 days (inbox only)
	$attention = [];
	$since = time() - OU_ATTENTION_DAYS * 86400;
	$table = mapi_folder_getcontentstable($inbox, MAPI_DEFERRED_ERRORS);
	mapi_table_restrict($table, [RES_AND, [
		[RES_PROPERTY, [RELOP => RELOP_GE, ULPROPTAG => PR_MESSAGE_DELIVERY_TIME, VALUE => $since]],
		[RES_OR, [
			[RES_CONTENT, [FUZZYLEVEL => FL_PREFIX | FL_IGNORECASE, ULPROPTAG => PR_MESSAGE_CLASS, VALUE => 'IPM.Schedule.Meeting.Request']],
			[RES_PROPERTY, [RELOP => RELOP_EQ, ULPROPTAG => PR_FLAG_STATUS, VALUE => 2]],
			[RES_AND, [
				[RES_PROPERTY, [RELOP => RELOP_EQ, ULPROPTAG => PR_IMPORTANCE, VALUE => IMPORTANCE_HIGH]],
				[RES_BITMASK, [ULTYPE => BMR_EQZ, ULPROPTAG => PR_MESSAGE_FLAGS, ULMASK => MSGFLAG_READ]],
			]],
		]],
	]], TBL_BATCH);
	mapi_table_sort($table, [PR_MESSAGE_DELIVERY_TIME => TABLE_SORT_DESCEND], TBL_BATCH);
	$cols = [PR_MESSAGE_CLASS, PR_FLAG_STATUS, PR_IMPORTANCE, PR_MESSAGE_FLAGS, PR_SUBJECT, PR_SENT_REPRESENTING_NAME, PR_MESSAGE_DELIVERY_TIME,
		PR_HASATTACH, $p["taskdue"]];
	foreach (mapi_table_queryrows($table, $cols, 0, OU_MAX_ATTENTION) as $r) {
		$class = (string) ($r[PR_MESSAGE_CLASS] ?? '');
		$kind = stripos($class, 'IPM.Schedule.Meeting.Request') === 0 ? 'invitation' : ((($r[PR_FLAG_STATUS] ?? 0) == 2) ? 'flagged' : 'important');
		$item = [
			"kind" => $kind, "from" => ou_str($r[PR_SENT_REPRESENTING_NAME] ?? '', 80), "subject" => ou_str($r[PR_SUBJECT] ?? '', 200),
			"received" => ou_iso((int) ($r[PR_MESSAGE_DELIVERY_TIME] ?? 0)),
			"unread" => ((($r[PR_MESSAGE_FLAGS] ?? 0) & MSGFLAG_READ) === 0), "attachments" => !empty($r[PR_HASATTACH]),
		];
		if ($kind === 'flagged' && is_int($r[$p["taskdue"]] ?? null)) {
			$item["due"] = ou_iso($r[$p["taskdue"]]);
		}
		$attention[] = $item;
	}

	ou_out(200, ["version" => 1, "mailbox" => ou_token_email($token), "unread" => (int) ($inboxProps[PR_CONTENT_UNREAD] ?? 0),
		"events" => $events, "attention" => $attention]);
}
catch (Throwable $e) {
	error_log('ou-summary: ' . get_class($e) . ' ' . $e->getMessage());
	ou_out(500, ['error' => 'reader_failed']);
}
