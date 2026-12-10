/* Office Unbound: voice and video calls from chat go through the organisation's own Meetings (owner decision 2026-12-10).
 * Element's own calling is switched off in config.json (UIFeature.voip false: no "you cannot call yourself", no Element public Jitsi,
 * no TURN needed). This script adds "Voice call" and "Video call" to the room header. A click opens a new meeting through the portal
 * (the portal signs the person in to the meeting, portal/app/main.py /meet/<room>) and posts the join link into the conversation with
 * Element's own client, so the message is end-to-end encrypted like any other. Loaded by front.conf next to precheck.js; the portal's
 * meeting address comes from config.json "ou_calls" (deploy/configure.py element_config); without it the script does nothing. */
(function () {
  "use strict";
  if (window.ouCalls) return;   // loaded once per page; window.ouCalls.stop() removes the observer (tests)
  var observer = null;
  window.ouCalls = {stop: function () { if (observer) observer.disconnect(); delete window.ouCalls; }};
  var WORDS = "abcdefghjkmnpqrstuvwxyz23456789";   // portal/app/meet.py new_room: three groups of four
  var start = null;

  function newRoom() {
    var b = new Uint8Array(12), out = "";
    window.crypto.getRandomValues(b);
    for (var i = 0; i < 12; i++) {
      out += WORDS[b[i] % WORDS.length];
      if (i === 3 || i === 7) out += "-";
    }
    return out;
  }

  function client() {
    var peg = window.mxMatrixClientPeg;
    return peg && typeof peg.get === "function" ? peg.get() : null;
  }

  function currentRoom(cli) {
    var ctx = window.mxSdkContext, id = ctx && ctx.roomViewStore && ctx.roomViewStore.getRoomId();
    return id && cli ? cli.getRoom(id) : null;
  }

  function others(cli, room) {
    var me = cli.getUserId();
    return room.getMembers().filter(function (m) {
      return m.userId !== me && (m.membership === "join" || m.membership === "invite");
    });
  }

  function note(text) {
    var old = document.getElementById("ou-call-note");
    if (old) old.remove();
    var d = document.createElement("div");
    d.id = "ou-call-note";
    d.setAttribute("role", "status");
    d.textContent = text;
    d.style.cssText = "position:fixed;left:50%;top:64px;transform:translateX(-50%);z-index:5000;max-width:min(440px,90vw);" +
      "padding:12px 16px;border-radius:8px;background:#1b1d22;color:#fff;font:14px/1.4 system-ui,sans-serif;box-shadow:0 4px 16px rgba(0,0,0,.3)";
    document.body.appendChild(d);
    setTimeout(function () { d.remove(); }, 7000);
  }

  function call(video) {
    var cli = client(), room = currentRoom(cli);
    if (!room) return;
    if (others(cli, room).length === 0) {
      note("There is no one else in this conversation. To call someone, start a chat with them (+ next to Home, then Start new chat) and call from there.");
      return;
    }
    var name = newRoom(), url = start + name + (video ? "" : "?audio=1");
    // open the meeting first: a popup must come straight from the click, before any await
    var w = window.open(url, "_blank");
    if (w) { try { w.opener = null; } catch (e) { /* the meeting page never needs this window */ } }
    var me = cli.getUser(cli.getUserId()), who = (me && me.displayName) || cli.getUserId();
    var what = video ? "a video call" : "a voice call";
    var esc = function (s) { return String(s).replace(/[&<>"]/g, function (c) { return {"&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;"}[c]; }); };
    cli.sendEvent(room.roomId, "m.room.message", {
      msgtype: "m.text",
      body: who + " started " + what + ". Join: " + url,
      format: "org.matrix.custom.html",
      formatted_body: esc(who) + " started " + what + ". <a href=\"" + esc(url) + "\">Join the call</a>"
    }).catch(function () { note("The call started, but the invitation could not be posted in this conversation. Share the link instead: " + url); });
    // no window object: a browser's popup blocker, or the Office Unbound app, which opens the meeting itself (its own window or the browser)
    if (!w) note("If the meeting did not open, use the Join the call link posted in this conversation.");
  }

  var ICONS = {
    voice: "M6.6 10.8a15.1 15.1 0 0 0 6.6 6.6l2.2-2.2c.3-.3.7-.4 1-.2 1.1.4 2.3.6 3.6.6.6 0 1 .4 1 1V20c0 .6-.4 1-1 1A17 17 0 0 1 3 4c0-.6.4-1 1-1h3.5c.6 0 1 .4 1 1 0 1.3.2 2.5.6 3.6.1.3 0 .7-.2 1l-2.3 2.2z",
    video: "M17 10.5V7c0-.6-.4-1-1-1H4c-.6 0-1 .4-1 1v10c0 .6.4 1 1 1h12c.6 0 1-.4 1-1v-3.5l4 4v-11l-4 4z"
  };

  function button(kind) {
    var b = document.createElement("button");
    var label = kind === "video" ? "Video call" : "Voice call";
    b.type = "button";
    b.className = "ou-call-button";
    b.setAttribute("aria-label", label);
    b.title = label + " (Office Unbound Meetings)";
    b.dataset.ouCall = kind;
    b.innerHTML = "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"" + ICONS[kind] + "\"/></svg>";
    b.style.cssText = "display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border:0;border-radius:50%;" +
      "background:transparent;color:var(--cpd-color-icon-secondary,#656d77);cursor:pointer;padding:0;flex:none";
    b.addEventListener("mouseenter", function () { b.style.background = "var(--cpd-color-bg-subtle-primary,rgba(0,0,0,.06))"; });
    b.addEventListener("mouseleave", function () { b.style.background = "transparent"; });
    b.addEventListener("click", function (e) { e.preventDefault(); e.stopPropagation(); call(kind === "video"); });
    return b;
  }

  function place() {
    var headers = document.querySelectorAll("header.mx_RoomHeader");
    for (var i = 0; i < headers.length; i++) {
      var h = headers[i];
      if (h.querySelector("[data-ou-call]")) continue;
      // Element 1.12's header (RoomHeader.tsx): avatar, the room name button (.mx_RoomHeader_infoWrapper), then its buttons (threads,
      // notifications, room info) as direct children. Ours go right after the name, before Element's own buttons.
      var info = h.querySelector(":scope > .mx_RoomHeader_infoWrapper");
      var box = document.createElement("span");
      box.className = "ou-call";
      box.style.cssText = "display:inline-flex;gap:4px;align-items:center;flex:none";
      box.appendChild(button("video"));
      box.appendChild(button("voice"));
      if (info) info.after(box); else h.appendChild(box);
    }
  }

  function boot() {
    fetch("/config.json", {cache: "no-store"}).then(function (r) { return r.json(); }).then(function (c) {
      var s = c && c.ou_calls && c.ou_calls.start;
      if (typeof s !== "string" || !/^https:\/\/[^\s"<>]+\/meet\/$/.test(s)) return;
      start = s;
      place();
      observer = new MutationObserver(place);
      observer.observe(document.body, {childList: true, subtree: true});
    }).catch(function () {});
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
