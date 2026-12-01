# Anonymous push demo — DPNS, relays, ForaTalk

A working sketch of the protocol in [An Open Letter to Apple and Google: Toward Anonymous Push Notifications](https://entelecheia.borisreitman.com/engineering/anonymous-mobile-notifications/).

ForaTalk is not only that push demo. It is also a sketch of **JavaScript backdoor protection** and of **anonymous chat keyed by cryptic channel IDs**.

The app server can notify a device **without holding a device token** and **without knowing which forum the user is in**. The client is static files, meant to be opened as `file://` or zipped and shared, so a compromised server cannot plant a script in the page. A forum’s name **is** a Bech32 secret (`foratalk1-…`); without that key nobody can read the channel, and the server never sees it.

## Pieces

| Folder | Role |
| --- | --- |
| `dpns/` | **Device Push Notification Service** — websocket APNs stand-in |
| `relay/` | Numbered relays (`1`, `2`, `3`, …). Users pick one at random |
| `server/` | ForaTalk app server. Never sees device tokens or channel keys |
| `foratalk/` | The “phone”: a webpage that is both the device and the ForaTalk client |

## How a forum works

A ForaTalk channel’s name **is** a 32-byte X25519 key. Create a forum and you get a Bech32 address (`foratalk1-…`), the same encoding as modern Bitcoin addresses: lowercase, checksummed, easy to copy. Dashes may be inserted anywhere for readability; they are stripped when the key is read. Share that key; without it you cannot read the channel.

Every connected device receives the same sealed broadcasts. The server only sees an opaque blob. This browser tries each key it holds; envelopes that do not open are dropped.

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

### 3. Anonymous “notify me via this relay”

A spent token proves the requester was enrolled, not who he is.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    Page->>Server: Unused blind token + relay N
    Note over Server: Valid signature, unknown user
    Server->>Page: OK
    Note over Server: Relay N is on the broadcast list
```

### 4. Send a forum message (dual-signature push)

The ciphertext carries the sender’s real name. The server sees only opaque hex. One server-minted ticket is signed into the authorization; DPNS allows that ticket once per device.

```mermaid
sequenceDiagram
    participant Page as ForaTalk page
    participant Server as ForaTalk server
    participant Relay as Relays
    participant DPNS
    participant Peer as Other ForaTalk pages
    Page->>Page: AES-GCM with forum key<br/>(real name + text)
    Page->>Server: Opaque body + spent blind token
    Server->>Server: Sign authorization<br/>(app id, expiry, ticket)
    Server->>Relay: Same blob + same authorization
    loop Each registered device
        Relay->>Relay: X25519 + AES-GCM, pad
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
    end
    subgraph server [ForaTalk server]
      ID[Username, password hash, real name]
      RL[Relay numbers]
      OB[Opaque message blobs]
    end
    subgraph relay [Relay]
      DC[Destination credentials]
    end
    subgraph dpns [DPNS]
      TOK[Device tokens]
      CT[Padded ciphertexts]
    end
    RN -->|inside forum ciphertext| page
    ID -.->|cannot link to| RL
    ID -.->|cannot link to| OB
    DT -->|never sent to| server
    FK -->|never sent to| server
```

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
3. In the second window, create a different account (or log in as someone else). Click **Join** and paste the key.
4. Send a message. Both windows that hold the key see it, labeled with the sender’s real name. A third window without the key still gets the envelope and cannot open it.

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
- Unlinkable tokens: textbook RSA blind signatures (not RFC 9474), issued only after username/password/real-name signup

The identified signup is unlinkable from later token spends. Photo upload is not required yet.
