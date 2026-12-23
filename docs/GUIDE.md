# Using Lullwire Relay

This guide is for everyone who chats. If you want to run a relay for your group, see the [hosting guide](SELF-HOSTING.md).

- [Start](#start)
- [Invite someone](#invite-someone)
- [Check the safety code](#check-the-safety-code)
- [Chat, send files, call](#chat-send-files-call)
- [No connection? Hand the message over](#no-connection-hand-the-message-over)
- [Don't lose your profile](#dont-lose-your-profile)
- [Move to a new phone](#move-to-a-new-phone)
- [When something doesn't work](#when-something-doesnt-work)

The pictures show the real app (0.10.0) with made-up people.

## Start

<img src="screenshots/01-start.png" alt="The welcome screen: a name field, an invite link field and the Create profile button" width="260" align="right">

1. Open the invite link you were sent, in any browser. Or install the [Android app](SELF-HOSTING.md#the-android-app) and paste the link on its welcome screen.
2. Type the name your contacts should see and tap **Create profile**. There is no phone number, email or password.
3. The app offers a **backup key**. Tap **Save backup key** and keep the file somewhere safe: it brings your profile back if you lose this device.
4. Optional: **Install** (on iPhone: Safari, **Share**, **Add to Home Screen**) gives it an icon, and it then opens without a connection too.

<br clear="right">

## Invite someone

<img src="screenshots/02-invite.png" alt="The invite screen: a large QR code with Share link and Copy link below it" width="260" align="right">

Tap **Invite** in your list of chats, then either:

- **side by side:** let them scan the code with their phone's camera, or with **Scan** in Lullwire, or
- **from a distance:** tap **Share link** or **Copy link** and send it any way you like.

They open it, pick a name, and you're connected. The person writing first appears in your list by themselves.

The invite code is dense. If a camera struggles, turn the screen brightness up and hold the camera steady, close enough for the code to fill the picture. The link always works too.

Treat the link as private: whoever has it can reach you. **Make a new link** on the same screen stops the old one from adding people directly; they then arrive as requests.

<br clear="right">

## Check the safety code

<img src="screenshots/03-safety.png" alt="The safety code screen: eight groups of characters and the They match button" width="260" align="right">

Do this once per contact. It proves nobody is sitting between you.

1. In the chat, tap the yellow bar.
2. Compare the eight groups with the same screen on their phone, in person or on a call. Don't send them by chat.
3. If they are the same, tap **They match**. The contact gets a check mark.

If they differ, don't tap it, and don't send anything private there. Delete the contact and invite each other again in person.

**Block** and **Delete contact** are on this screen too. Tap the name at the top of a chat to come back here at any time.

<br clear="right">

## Chat, send files, call

| Your chats | A chat |
|---|---|
| <img src="screenshots/05-chats.png" alt="The list of chats, with Scan and Settings at the top and Invite and Paste below" width="260"> | <img src="screenshots/04-chat.png" alt="A chat with a verified contact, with call buttons at the top" width="260"> |

- **Files:** the paperclip sends any file up to 16 MB. Photos get a preview; **Save** keeps a copy.
- **Calls:** the phone and camera buttons at the top. They need a relay that carries calls (the single-file PHP relay doesn't).
- **"sent"** means the relay has the message, not that it was read. It waits there up to 14 days.
- **"not sent, tap to retry"** means it never reached the relay. Tap it when you're back online, or hand it over.
- **Requests:** a stranger's first message arrives as a request. Replying accepts it.

## No connection? Hand the message over

When a message can't be sent (no signal, an internet shutdown, the relay is down), it can travel as a QR code, a file or a piece of text. It is encrypted for your contact alone, so anyone can carry it.

| 1. It can't be sent | 2. Show the codes | 3. They have it |
|---|---|---|
| <img src="screenshots/06-no-signal.png" alt="A message marked not sent, and a green bar offering to hand it over" width="230"> | <img src="screenshots/07-hand-over.png" alt="The Hand over screen: a QR code, Previous, Next, Save file, Copy text and Done" width="230"> | <img src="screenshots/08-received.png" alt="The message in the other person's chat, and a green bar to confirm it" width="230"> |

**To hand it over**

1. Write the message as usual. When it can't be sent, a green bar appears. Tap it.
2. Then choose:
   - **side by side:** hold your screen up to their camera. Several codes change by themselves; keep the camera on them.
   - **through someone else, a memory stick, a printout or any other app:** **Save file**, **Copy text** or **Share**.
3. Tap **Done**. The message shows as *shown as a code, not confirmed yet*.

**To receive it**

- a code: tap **Scan** at the top of your chats and point the camera at it;
- a picture or file: **Scan**, then **Choose a picture or file**;
- text: tap **Paste** and paste it in. Extra words around it don't matter.

It lands in the normal chat. The order doesn't matter, and reading the same code twice never shows a message twice.

**To confirm it**

The green bar then offers to confirm. Show those codes back, and the sender sees *delivered by hand*. If you do nothing, the confirmation goes by itself once you're online (to contacts on your own relay), or with your next message (to contacts on another one).

**Good to know**

- It works between people who are **already contacts**, and both need version **0.10.0 or newer**.
- **Text messages only,** no files or calls.
- If the connection comes back first, tapping the message to send it normally is safe: it still shows once.
- A carrier can't read it or see whose it is, but can tell that it's a Lullwire message and roughly how long it is.
- The app has to be opened on that device before. In a browser, install it or visit it once while online, so it can start without a connection.

## Don't lose your profile

<img src="screenshots/09-recovery.png" alt="Settings with eight recovery words and a field to type them back" width="260" align="right">

There is no "forgot password": nobody but you has your keys. Use at least one of these, both in **Settings**:

- **Backup key:** a small file. On a new device, choose **Restore from backup key** and pick it.
- **Recovery words:** 8 words to write on paper. Tap **Turn on recovery words**, write them down in order, and type them back. (The ones in the picture belong to nobody.)

Anyone who has the file or the words can become you, so keep them private.

They bring back your profile and contacts, **not your messages**: those exist only on the device that received them.

An **app lock** (a passphrase asked at every start) is in **Settings** too. It protects your messages if someone takes the device.

<br clear="right">

## Move to a new phone

While you still have the old one:

1. On the new phone, open your relay's address, tap **Other ways**, then **Move from my other device**. It shows a code.
2. On the old phone, tap **Scan** and point it at the code.
3. Check that both show the same 12-digit number, then tap **Approve and move** on the old phone.

The profile and contacts move over. The old phone signs out and its messages are erased. A profile lives on one device at a time.

## When something doesn't work

| What you see | What to do |
|---|---|
| **"No internet connection"** or **"Offline"** | Nothing is lost. Messages you write can be [handed over](#no-connection-hand-the-message-over), or sent later with a tap. |
| **"Nothing new here"** after scanning | You already have those messages, or they are for someone else (only that person can open them), or they were made for an older copy of your app. |
| **"This is from …, whom you blocked"** | Add them again with their invite (**Paste** or **Scan**); the app asks whether to unblock them. Then read the code again. |
| **A code won't scan** | More brightness, no glare, and let the code fill the picture. Or use **Save file** / **Copy text** on the other side. |
| **No call buttons** | Your relay doesn't carry calls. See [Troubleshooting](SELF-HOSTING.md#troubleshooting). |

> ⚠️ Lullwire Relay is experimental and has **not been audited by outside cryptographers**. If your safety depends on your messages, use [Signal](https://signal.org) or [SimpleX](https://simplex.chat). What it protects and what it doesn't is in [SECURITY.md](../SECURITY.md).
