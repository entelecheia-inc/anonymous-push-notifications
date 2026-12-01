# Anonymous push demo — DPNS, relays, ForaTalk

A working sketch of the protocol in [An Open Letter to Apple and Google: Toward Anonymous Push Notifications](https://entelecheia.borisreitman.com/engineering/anonymous-mobile-notifications/).

ForaTalk is not only that push demo. It is also a sketch of **JavaScript backdoor protection** and of **anonymous chat keyed by cryptic channel IDs**.

The app server notifies exactly the members of a forum **without holding a device token** and **without knowing who the members are**. The client is static files, meant to be opened as `file://` or zipped and shared, so a compromised server cannot plant a script in the page. A forum’s name **is** a Bech32 secret (`foratalk1-…`); without that key nobody can read the channel. The server never sees the key, only its SHA-256 hash.

## Pieces

| Folder | Role |
| --- | --- |
| `dpns/` | **Device Push Notification Service** — websocket APNs stand-in |
| `relay/` | Numbered relays (`1`, `2`, `3`, …). Users pick one at random |
| `server/` | ForaTalk app server. Never sees device tokens or channel keys |
| `foratalk/` | The “phone”: a webpage that is both the device and the ForaTalk client |

## How a forum works

A ForaTalk channel’s name **is** a 32-byte X25519 key. Create a forum and you get a Bech32 address (`foratalk1-…`), the same encoding as modern Bitcoin addresses: lowercase, checksummed, easy to copy. Dashes may be inserted anywhere for readability; they are stripped when the key is read. Share that key; without it you cannot read the channel.

Each browser tab makes a random **incognito ID**. Anonymously, it tells the server which relay reaches that ID, and which channels the ID has joined. A channel is named to the server by the SHA-256 hash of its key, so the server can group members without being able to read a message.

A post carries the channel hash and an opaque blob. The server sends the blob to each member of that channel through the member’s relay, and to nobody else. The browser tries each key it holds to open the envelope.

The key in the URL hash (`#foratalk1…`) stays in the browser. It is not sent to the server.

## Implementation flows

APNS would need to issue destination credentials and accept a dual-signature request. DPNS is that clone, over websockets, with the webpage standing in for the phone.

### 1. Identified signup, then blind-signed tokens

The server sees username, password, and real name. It signs blinded values and never learns the tokens. Later spends cannot be linked to this account.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    Page->>Server: Sign up (username, password, real name)
    Note over Server: Identity is known
    Server->>Page: Session
    Page->>Page: Create tokens, blind them
    Page->>Server: Blind-sign (session + blinded tokens)
    Note over Server: Signs without seeing tokens
    Server->>Page: Blind signatures
    Page->>Page: Unblind and store tokens
```

### 2. Device registers with DPNS and a relay

On page load the ForaTalk server returns how many relays are live (and their URLs). The client picks one at random. The destination credential never goes to the ForaTalk server.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    participant DPNS
    participant Relay as Relay N
    Page->>Server: GET /v1/config
    Server->>Page: relay_count + live relay URLs
    Page->>DPNS: WebSocket connect
    DPNS->>Page: Ed25519 destination credential<br/>(device token + expiry)
    Page->>Relay: Destination credential + X25519 public key
    Note over Relay: Can reach only this device
```

### 3. Anonymous “notify me via this relay” and “I joined this channel”

A spent token proves the requester was enrolled, not who he is. The incognito ID tells the server that two requests come from the same member, without naming an account.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Relay as Relay N
    participant Server as ForaTalk server
    Note over Page: Holds a random incognito ID
    Page->>Relay: Incognito ID + destination credential<br/>+ X25519 public key
    Page->>Server: Unused blind token + incognito ID + relay N
    Note over Server: Valid signature, unknown user.<br/>Reach this ID via relay N
    loop Each forum
        Page->>Server: Unused blind token + incognito ID<br/>+ SHA-256(forum key)
        Note over Server: This ID is in this channel
    end
```

The page repeats these announcements each time it connects to DPNS, because it then holds a new destination credential.

### 4. Send a forum message (dual-signature push)

The ciphertext carries the sender’s real name. The server sees the channel hash and opaque hex. A post does not carry the sender’s incognito ID. One server-minted ticket is signed into the authorization; DPNS allows that ticket once per device.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    participant Relay as Member's relay
    participant DPNS
    participant Peer as Member's page
    Page->>Page: AES-GCM with forum key<br/>(real name + text)
    Page->>Server: Channel hash + opaque body<br/>+ spent blind token
    Server->>Server: Look up the channel's members.<br/>Sign authorization<br/>(app id, expiry, ticket)
    loop Each member of the channel
        Server->>Relay: Incognito ID + blob + authorization
        Relay->>Relay: Find that ID's device.<br/>X25519 + AES-GCM, pad
        Relay->>DPNS: Destination credential + authorization + ciphertext
        Note over DPNS: Verify DPNS dest sig,<br/>server auth sig + ticket
        DPNS->>Peer: WebSocket ciphertext
        Peer->>Peer: Open box, try forum keys
    end
```

### 5. What each party can see

```mermaid
flowchart LR
    subgraph page [ForaTalk page]
      RN[Real name]
      FK[Forum key]
      DT[Device token]
      BT[Blind tokens]
      PI[Incognito ID]
    end
    subgraph server [ForaTalk server]
      ID[Username, password hash, real name]
      IN[Incognito IDs and their relays]
      CH[Channel hashes and their members]
      OB[Opaque message blobs]
    end
    subgraph relay [Relay]
      DC[Incognito IDs and destination credentials]
    end
    subgraph dpns [DPNS]
      TOK[Device tokens]
      CT[Padded ciphertexts]
    end
    RN -->|inside forum ciphertext| page
    ID -.->|cannot link to| IN
    ID -.->|cannot link to| CH
    DT -->|never sent to| server
    FK -->|never sent to| server
```

### What this demo does not hide or protect

- The server sees which incognito IDs share a channel, and every channel one ID has joined. If an ID is ever linked to a person, all of that ID’s memberships are linked to him.
- The demo runs on one host with no delays. A real client must announce from an IP address the server cannot link to him, and not right after obtaining tokens; otherwise address and timing link the incognito ID to the account.
- The server cannot check that a member holds the forum key. Anyone enrolled who learns a channel hash can join it and receive its envelopes, though he cannot open them.
- A relay sees which incognito IDs receive the same blob, so a relay shared by several users learns that they share a channel.
- An incognito ID is a bearer secret: whoever knows it can redirect its notifications.
- The server holds memberships in memory and never expires them. After a server restart, restart the whole demo and reload the pages.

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
3. In the second window, create a different account (or log in as someone else). Click **Join** and paste the key. The page tells the server that its incognito ID joined the channel.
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
- Forum key: a 32-byte X25519 private key, generated in Chrome via Web Crypto, shown as Bech32 (`foratalk1…`). Messages are AES-256-GCM under that key, padded
- Channel ID: SHA-256 of the 32-byte forum key
- Incognito ID: 32 random bytes, kept for the browser tab session
- Unlinkable tokens: textbook RSA blind signatures (not RFC 9474), issued only after username/password/real-name signup

The identified signup is unlinkable from later token spends. Photo upload is not required yet.
