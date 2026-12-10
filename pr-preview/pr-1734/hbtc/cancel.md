# Cancel a Withdrawal

*[Documentation index](/hashi/design/llms.txt) · [Full index](/hashi/design/llms-full.txt)*

> When you can cancel a pending Hashi withdrawal and how to do it with the CLI or the TypeScript SDK to get your hBTC back.

A [withdrawal request](withdraw.mdx) waits in a queue before Hashi commits it
to a Bitcoin transaction. While it waits, you can cancel it and get your `hBTC`
back. You submit a cancellation with the [Hashi CLI](../reference/cli.mdx) or
the TypeScript SDK.

## When you can cancel

The onchain contract enforces 3 conditions. All of them must hold:

- **You made the request:** Only the Sui address that submitted the request
  can cancel it.
- **Hashi has not committed it yet:** The request must still be in the
  Requested or Approved state. Hashi burns the `hBTC` when the committee
  commits the request to a Bitcoin transaction, not when Bitcoin confirms the
  transaction. After the commitment, you cannot cancel the request.
- **The cooldown has passed:** At least
  [`withdrawal_cancellation_cooldown_ms`](../config.mdx#withdrawal_cancellation_cooldown_ms)
  must have elapsed since you submitted the request. The cooldown stops rapid
  submit-and-cancel cycles from interfering with processing.

Common reasons to cancel include a request that is larger than the Guardian
rate limiter's maximum capacity, which Hashi skips until governance raises the limit,
and a destination address you entered incorrectly. See
[Rate Limiting Withdrawals](../limiter.mdx) for how the limiter affects queued
requests.

## Cancel with the CLI

You need the withdrawal request ID that `hashi withdraw request` printed. If
you did not keep it, list your requests:

```bash
hashi withdraw -c hashi-cli.toml list --json
```

Then cancel:

```bash
hashi withdraw -c hashi-cli.toml cancel <request-id>
```

CLI global options such as `-c` belong after the first-level subcommand. See
[Global options](../reference/cli.mdx#global-options).

## Cancel with the TypeScript SDK

Pass the request ID you extracted from the `WithdrawalRequested` event when
you [submitted the withdrawal](withdraw.mdx#withdraw-with-the-typescript-sdk):

```ts
await client.hashi.cancelWithdrawal({ signer, requestId });
```

The SDK does not check the 3 conditions before signing. If any of them fails,
the Sui transaction aborts and your `hBTC` stays locked in the request. See
[If your cancellation fails](#if-your-cancellation-fails).

## After you cancel

Hashi returns the full `hBTC` amount to your Sui address in the same
transaction. The request's status becomes cancelled, and
`client.hashi.view.withdrawalStatus` reports it as `cancelled`. You can
confirm the refund with the balance command or the balance reader described in
[Deposit BTC](deposit.mdx#step-3-check-your-hbtc-balance).

## If your cancellation fails

A failed cancellation, from the CLI or the SDK, aborts the Sui transaction in
the `hashi::withdraw` Move module. The abort error names the condition that
failed:

- **`ECannotCancelProcessingWithdrawal`** (`Cannot cancel a withdrawal that is
  already being processed`): The committee has already committed the request
  to a Bitcoin transaction. You cannot cancel it.
- **`EUnauthorizedCancellation`** (`Only the original requester can cancel`):
  The transaction came from a different Sui address. Sign with the address
  that submitted the request.
- **`ECooldownNotElapsed`** (`Cancellation cooldown has not elapsed`):
  Wait until `withdrawal_cancellation_cooldown_ms` has passed since you
  submitted the request, then try again. The retry succeeds only if Hashi has
  not committed the request in the meantime.
