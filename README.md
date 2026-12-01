# Anonymous push demo — DPNS, relays, ForaTalk

A working sketch of the protocol in [An Open Letter to Apple and Google: Toward Anonymous Push Notifications](https://entelecheia.borisreitman.com/engineering/anonymous-mobile-notifications/).

ForaTalk is not only that push demo. It is also a sketch of **JavaScript backdoor protection** and of **anonymous chat keyed by cryptic channel IDs**.

The app server notifies exactly the members of a forum **without holding a device token** and **without knowing who the members are**. The client is static files, meant to be opened as `file://` or zipped and shared, so a compromised server cannot plant a script in the page. A forum’s name **is** a Bech32 secret (`foratalk1-…`); without that key nobody can read the channel. The server never sees the key, only its SHA-256 hash.

## Pieces

| Folder | Role |
| --- | --- |
| `dpns/` | **Device Push Notification Service** — websocket APNs stand-in. Delivers to a device only with the server’s permit for it |
| `relay/` | Numbered relays (`1`, `2`, `3`, …). Each device picks one at random. A relay stores no devices; it opens a sealed destination and forwards to DPNS |
| `server/` | ForaTalk app server. Never sees device tokens or channel keys |
| `foratalk/` | The “phone”: a webpage that is both the device and the ForaTalk client |

## How a forum works

A ForaTalk channel’s name **is** a 32-byte X25519 key. Create a forum and you get a Bech32 address (`foratalk1-…`), the same encoding as modern Bitcoin addresses: lowercase, checksummed, easy to copy. Dashes may be inserted anywhere for readability; they are stripped when the key is read. Share that key; without it you cannot read the channel.

A user and his devices are named separately. For each channel, a member has one **incognito ID**, and each of his devices has its own **device ID**. Both are hashes:

- **Incognito ID** = SHA-256(user seed ‖ channel key). The seed belongs to the user. The browser keeps one per username in `localStorage`, so every tab signed in as him has the same incognito ID in a channel.
- **Device ID** = SHA-256(device seed ‖ device token ‖ channel key). The device token is the real device ID, which DPNS issues; the server never sees it. A tab stands for one device running one copy of the app, with its own device token and seed.

The server can keep track of each device by its device ID, but cannot link that hash to the device token. The seed is what protects the link: DPNS knows every token, so a hash of the token alone, or one that anyone else could recompute, could be matched to it. The channel key makes the ID differ between channels.

The right to notify a device is a **permit**: the server’s signature over that device’s token, made with [blind signing](https://www.rfc-editor.org/rfc/rfc9474.html). The device blinds the token, the server signs without seeing it, and the device removes the blinding. DPNS delivers only if the permit is signed for the very token it is asked to push to. The server grants the right without learning which device holds it, and cannot match the finished permit with what it signed.

A device ID cannot be used to reach a device. For that, the device encrypts its destination credential, permit and public key to its relay’s public key, and gives the server this **sealed destination**. The server cannot open it, and sends it back with every notification. The relay opens it, encrypts the notification for the device, forwards it to DPNS, and keeps nothing. Encryption is randomized, so the sealed destinations of one device cannot be matched across channels. DPNS never sees a device ID or a sealed destination.

Each device anonymously tells the server that it belongs to this incognito ID in this channel, which relay reaches it, and the sealed destination to send there. A channel is named to the server by the SHA-256 hash of its key, so the server can group members without being able to read a message.

Push notifications go to devices. A post carries the channel hash and an opaque blob, and the server sends the blob to every device listed under every member of that channel, each through its own relay, and to nobody else. The browser tries each key it holds to open the envelope.

A device checks what its relay delivers. The server numbers the notifications it sends each device ID, and signs each number together with the device ID, the time and the message. The app rejects anything the server did not sign for it, and any number it has already seen. A skipped number shows that something is missing. When a device joins a forum again, as it does on each new DPNS connection, the server’s reply says how many it sent that device ID and how many the relay claimed to deliver. If more are missing than the relay admitted failing to deliver, the relay or DPNS is not telling the truth.

The key in the URL hash (`#foratalk1…`) stays in the browser. It is not sent to the server.

## Implementation flows

APNS would need to issue destination credentials and accept a request carrying that credential, a permit and an authorization. DPNS is that clone, over websockets, with the webpage standing in for the phone.

### 1. Identified signup, then blind-signed tokens

The server sees username, password, and real name. It signs blinded values and never learns the tokens. Later spends cannot be linked to this account.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    Page->>Server: Sign up (username, password, real name)
    Note over Server: Identity is known
    Server->>Page: Session
    Note over Page: Create tokens, blind them
    Page->>Server: Blind-sign (session + blinded tokens)
    Note over Server: Signs without seeing tokens
    Server->>Page: Blind signatures
    Note over Page: Unblind and store tokens
```

### 2. Device registers with DPNS and picks a relay

On page load the ForaTalk server returns how many relays are live (and their URLs). The client picks one at random and asks that relay for its public key. The ForaTalk server receives the destination credential only in sealed form.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    participant DPNS
    participant Relay as Relay N
    Page->>Server: GET /v1/config
    Server->>Page: relay_count + live relay URLs
    Page->>DPNS: WebSocket connect<br/>(with its device token, if it has one)
    DPNS->>Page: Ed25519 destination credential<br/>(device token + expiry)
    Page->>Relay: GET /v1/info
    Relay->>Page: Relay's X25519 public key
    Note over Page: Seals destinations for this relay
```

### 3. Anonymous “I joined this channel, notify me via this relay”

A spent token proves the requester was enrolled, not who he is. The incognito ID and the device ID are used in one channel only, so they do not tie that membership to his other channels.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    participant DPNS
    Note over Page: Holds the user's seed<br/>and this device's seed
    Page->>DPNS: GET /v1/permit-key
    DPNS->>Page: The app's permit key
    Page->>Server: Unused blind token<br/>+ blinded device token
    Server->>Page: Blind signature
    Note over Page: Unblind: the permit
    loop Each forum
        Note over Page: Incognito ID =<br/>SHA-256(user seed, forum key)<br/>Device ID = SHA-256(device seed,<br/>device token, forum key)
        Note over Page: Seal for relay N:<br/>destination credential<br/>+ permit + public key
        Page->>Server: Unused blind token + incognito ID<br/>+ device ID + SHA-256(forum key)<br/>+ relay N + sealed destination
        Note over Server: Valid signature, unknown user.<br/>This ID is in this channel and has<br/>this device, reachable via relay N
    end
```

The page repeats these announcements each time it connects to DPNS, because it then holds a new destination credential. It keeps its device token across reloads, so its device IDs stay the same.

### 4. Send a forum message

The ciphertext carries the sender’s real name. The server sees the channel hash and opaque hex. A post carries neither the sender’s incognito ID nor his device ID. One server-minted ticket is signed into the authorization; DPNS allows that ticket once per device.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    participant Relay as Device's relay
    participant DPNS
    participant Peer as Member's device
    Note over Page: AES-GCM with forum key<br/>(real name + text)
    Page->>Server: Channel hash + opaque body<br/>+ spent blind token
    Note over Server: Look up the channel's members.<br/>Sign authorization<br/>(app id, expiry, ticket)
    loop Each device of each member
        Note over Server: Sign device ID, number,<br/>time and blob
        Server->>Relay: Sealed destination + blob<br/>+ blob signature + authorization
        Note over Relay: Open the sealed destination.<br/>Encrypt blob + its signature<br/>(X25519 + AES-GCM), pad
        Relay->>DPNS: Destination credential + permit<br/>+ authorization + ciphertext
        Note over DPNS: Verify DPNS dest sig,<br/>permit for this token,<br/>server auth sig + ticket
        DPNS->>Peer: WebSocket ciphertext
        Note over Peer: Open box. Verify server<br/>signature, time and number.<br/>Try forum keys
    end
```

### 5. What each party can see

```mermaid
flowchart LR
    subgraph page [ForaTalk page]
      RN[Real name<br/>inside forum ciphertext]
      FK[Forum key]
      DT[Device token]
      BT[Blind tokens]
      PI[User seed and device seed]
      PM[Permit]
    end
    subgraph server [ForaTalk server]
      ID[Username, password hash, real name]
      CH[Channel hashes, member incognito IDs,<br/>device IDs, relays, sealed destinations]
      OB[Opaque message blobs]
    end
    subgraph relay [Relay]
      DC[Its own key pair.<br/>A destination only while forwarding]
    end
    subgraph dpns [DPNS]
      TOK[Device tokens]
      PK[Permits, and the app's keys]
      CT[Padded ciphertexts]
    end
    ID -.->|cannot link to| CH
    DT -->|never sent to| server
    FK -->|never sent to| server
    style RN fill:#fff5ad,stroke:#aaaa33,color:#333
```

### What this demo does not hide or protect

- The demo runs on one host with no delays, and a page announces its forums back to back through one relay. A real client must announce each forum separately, from an IP address the server cannot link to him, and not right after obtaining tokens; otherwise address and timing link his incognito IDs to each other and to his account.
- A relay used by one person only would identify him across channels, so it must be shared or reached through a relay group.
- The page learns a relay’s URL from the server and the relay’s key from that URL, so a dishonest server could list a relay of its own and open the sealed destinations. A real device must get its relay’s address and key from a source the server cannot change.
- A relay that stores nothing cannot hold notifications or send them on a fixed schedule, the letter’s defense against timing attacks on frequent notifications.
- The server cannot check that a member holds the forum key. Anyone enrolled who learns a channel hash can join it and receive its envelopes, though he cannot open them.
- The server sees how many devices are under an incognito ID, and each one’s relay.
- The user seed stays in one browser. Signing in from another browser or computer makes a new one, so the server counts him as another member. Chrome also gives all `file://` pages one `localStorage`, so another local page opened in the same browser could read the seed.
- A permit covers one device but not one push. A faulty relay that has seen a permit can pair it with an authorization issued for another push. DPNS does not check content, because it sees only what the relay encrypted, so it delivers whatever the relay attaches. The app rejects what the server did not sign for it within the last minute, and repeats. The relay can still drop or delay notifications.
- A missing notification does not show who lost it: the relay, DPNS, or a device that was offline (this DPNS holds nothing for later). It is noticed at the next notification or the next join, and nothing resends it. Until then, a loss with nothing after it stays hidden.
- The page fetches the server’s signing key from the server at the address in its `config.js`. A real app would have the key built in.
- Each post’s authorization carries a random ticket, which the server creates and DPNS receives. If they cooperate, they can list the device tokens that received one post, and so find the devices in a channel. The letter’s authorization has no ticket.
- A blind permit cannot be withdrawn on its own. A real server would expire permits by changing its permit key regularly; the demo never changes it.
- The server must use one permit key for everyone, or the key would mark the device. The page takes the key from DPNS at the address in its own `config.js`, and DPNS must give every device the same one.
- The demo’s DPNS accepts an app’s keys from anyone who can reach it. A real push service must authenticate whoever registers them.
- DPNS lets a page keep its device token by presenting it again, so whoever knows a token can take over its connection. A real push service authenticates the device. When a tab is duplicated, the copy takes the token this way and the original becomes a new device.
- A relay sees a device token each time it opens a sealed destination, and sees which notifications carry the same blob. A relay shared by several users can therefore learn which devices receive the same posts. A faulty relay can record what it sees.
- Both kinds of ID are bearer secrets: whoever knows an incognito ID can add a device under it, and whoever also knows one of its device IDs can replace that device’s sealed destination.
- The server holds memberships in memory and never expires them, so a closed tab stays listed and counts as a failed delivery. After a server restart, restart the whole demo and reload the pages.

## How to use

### Start the backends

```bash
npm install
npm run demo
```

That starts DPNS (`:9000`), the ForaTalk server (`:8080`), and three relays (`:8101`–`:8103`). Leave it running.

Open the static page in Chrome as a file (two windows, two people):

`file:///…/anonymous-push/foratalk/index.html`

The demo process prints the exact `file://` URL. You can also open [http://127.0.0.1:8080](http://127.0.0.1:8080).

`file://` keeps the page and its scripts on disk, so a compromised ForaTalk server cannot plant a JavaScript backdoor in the client. That only holds if every JS resource is a local file you already trust, or is loaded with [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity); a script fetched from the network without an integrity hash can still be swapped.

`foratalk/` is only those static files. Zip that folder and send it; the other person opens `index.html` as `file://`. That is a trusted client, not the chat. The forum is the `foratalk1-…` key — send that separately. Both people still need DPNS, the relays, and the ForaTalk server. This demo’s `config.js` points at `127.0.0.1`, so a zip on another machine will not reach these backends unless he changes those URLs, or they both run `npm run demo` on the same host.

Start more relays with `RELAY_COUNT=5 npm run demo`, or individually:

```bash
node dpns/index.js
node server/index.js
node relay/index.js 1
node relay/index.js 2
```

### Sign up and chat

1. In the first window, create an account: username, password, real name. The server sees this and blind-signs tokens.
2. Click **New forum**. Copy the `foratalk1-…` key (dashes are optional when pasting).
3. In the second window, create a different account (or log in as someone else). Click **Join** and paste the key. The page tells the server that this device belongs to its user’s incognito ID in the channel. A further window signed in as the same user, once it joins the forum, is a second device under the same incognito ID, and both are notified.
4. Send a message. Both windows that hold the key see it, labeled with the sender’s real name. A third window that has not joined the forum is not notified. The server console shows the anonymous joins, and [`/v1/what-i-know`](http://127.0.0.1:8080/v1/what-i-know) shows what the server holds.

### Forgot password

Passwords are stored only as scrypt hashes (`salt` + `password_hash` in `data/users.json`). There is no reset. Delete the username so he can sign up again with the same name.

```bash
npm run delete-user -- --list
npm run delete-user -- alice
```

`--list` prints username and real name only, never hashes. The running server rereads the user file on each request, so a delete takes effect without restarting. Then he opens the page and creates a new account with that username.

## Crypto (demo-grade)

- Destination credentials and send authorizations: Ed25519 (tweetnacl on the Node services)
- Relay → device envelope: X25519 ECDH + AES-256-GCM, padded to 2048 bytes. The ForaTalk page opens this with `crypto.subtle` (`X25519`)
- Sealed destination: the same construction under the relay’s X25519 key, padded to 1536 bytes. Each relay keeps its key pair in `data/`
- Notification signature: the server’s Ed25519 signature over `notification|app|device ID|since|number|time|message`, carried inside the relay’s encryption (`since` is when the server began counting). The page rejects a time more than 60 seconds off
- Permit: textbook RSA blind signature over `permit|app|device token`, under a key separate from the one for unlinkable tokens
- Forum key: a 32-byte X25519 private key, generated in Chrome via Web Crypto, shown as Bech32 (`foratalk1…`). Messages are AES-256-GCM under that key, padded
- Channel ID: SHA-256 of the 32-byte forum key
- Incognito ID: SHA-256(user seed ‖ forum key); the seed is 32 random bytes kept per username in the browser’s `localStorage`
- Device ID: SHA-256(device seed ‖ device token ‖ forum key); the seed is 32 random bytes kept for the browser tab session
- Unlinkable tokens: textbook RSA blind signatures (not RFC 9474), issued only after username/password/real-name signup

The identified signup is unlinkable from later token spends. Photo upload is not required yet.
