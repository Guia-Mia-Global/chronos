// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IRoundOracle} from "./interfaces/IRoundOracle.sol";

/**
 * @title ChronosSealedBidAuction
 * @notice First-price sealed-bid auction where bids are time-locked to the
 *         auction's closing beacon round.
 *
 * Each bid carries:
 *   - commitment = keccak256(abi.encode(bidder, amount, salt))
 *   - ciphertext = timelock(abi.encode(bidder, amount, salt), endRound)   (emitted, not stored)
 *   - an ETH deposit >= amount (deposit size is public; over-deposit to hide the bid)
 *
 * Nobody, including the seller and the bidder, can read a bid before `endRound`.
 * After it, anyone can decrypt an honest ciphertext from the event log and call
 * `revealBid`.
 *
 * The contract cannot check that a ciphertext really encrypts the committed bid.
 * A bidder could post garbage and decide later whether to reveal. That option is
 * made worthless: a bid that is not revealed inside the reveal window forfeits its
 * whole deposit to `forfeitRecipient` (never the seller, who must not profit from
 * bids staying hidden). An honest bidder knows their own (amount, salt) and can
 * always reveal themselves.
 *
 * Bidding closes `closeMargin` seconds before the round is emitted, so a
 * transaction cannot be included in a block stamped "before the round" after
 * the beacon is already public.
 *
 * Settlement is per bidder (`settle` / `withdraw`): no loop over all bidders,
 * so the number of bids can never make the auction impossible to finish.
 *
 * If the oracle never reports the closing round (its beacon network died, or nobody
 * relays), nothing can be revealed. After `ABORT_GRACE` anyone can `abort()`, which
 * refunds every deposit in full, so funds are never stuck.
 *
 * Bidders must check what the seller chose at deployment:
 *   - `oracle`: it decides when the round counts as reached. It must be a strict
 *     `BeaconOracle` for the network the bids are locked to. A dishonest oracle could
 *     open the reveal window before anyone can decrypt, forfeiting every bid.
 *   - `forfeitRecipient`: only address(0) is beyond the seller's reach by construction.
 *   - `revealWindow` and the close margin: they must be comfortable for the chain in use.
 */
contract ChronosSealedBidAuction {
    struct Bid {
        bytes32 commitment;
        uint256 deposit;
        uint256 amount;
        uint64 order;
        bool revealed;
        bool valid;
        bool settled;
    }

    uint64 public constant MIN_CLOSE_MARGIN = 30 seconds;
    uint64 public constant MIN_REVEAL_WINDOW = 1 hours;
    /// @notice How long after the scheduled round the auction can be aborted if the oracle never reported it.
    uint64 public constant ABORT_GRACE = 14 days;

    IRoundOracle public immutable oracle;
    address public immutable seller;
    /// @notice Receives the deposits of bids nobody revealed. address(0) burns them (they stay locked here).
    ///         The contract only rules out the seller address itself; bidders should check this value before
    ///         bidding. Burning is the one setting that is beyond the reach of the seller by construction.
    address public immutable forfeitRecipient;
    uint64 public immutable endRound;
    /// @notice Unix time after which no bid is accepted.
    uint64 public immutable biddingDeadline;
    /// @notice Scheduled time of the closing round.
    uint64 public immutable endTime;
    uint64 public immutable revealWindow;
    uint256 public immutable reservePrice;
    string public item;

    mapping(address bidder => Bid) public bids;
    address[] public bidders;
    mapping(address account => uint256) public pendingWithdrawals;

    /// @notice When the closing round was first seen as reached on-chain; the reveal window starts here.
    uint64 public revealOpenedAt;
    address public winner;
    uint256 public winningAmount;
    uint64 private _winnerOrder;
    bool public finalized;
    /// @notice True when the auction ended without a reveal phase: every deposit is refunded in full.
    bool public aborted;
    bool private _locked;

    event BidPlaced(address indexed bidder, bytes32 commitment, uint256 deposit, bytes ciphertext);
    event RevealOpened(uint64 at, uint256 deadline);
    event BidRevealed(address indexed bidder, uint256 amount, bool valid, address indexed revealer);
    event AuctionFinalized(address indexed winner, uint256 amount);
    event AuctionAborted(uint256 at);
    event BidSettled(address indexed bidder, uint256 refund);
    event DepositForfeited(address indexed bidder, uint256 amount);
    event Withdrawal(address indexed account, uint256 amount);

    error InvalidConfig();
    error BiddingClosed();
    error AlreadyBid();
    error EmptyCommitment();
    error DepositTooLow(uint256 minimum);
    error RoundNotReached();
    error NoSuchBid();
    error AlreadyRevealed();
    error CommitmentMismatch();
    error RevealWindowOpen(uint256 closesAt);
    error RevealWindowClosed();
    error AlreadyFinalized();
    error NotFinalized();
    error CannotAbort();
    error NothingToWithdraw();
    error TransferFailed();
    error Reentrancy();

    modifier nonReentrant() {
        if (_locked) revert Reentrancy();
        _locked = true;
        _;
        _locked = false;
    }

    constructor(
        IRoundOracle oracle_,
        address seller_,
        address forfeitRecipient_,
        uint64 endRound_,
        uint64 closeMargin_,
        uint64 revealWindow_,
        uint256 reservePrice_,
        string memory item_
    ) {
        if (seller_ == address(0) || forfeitRecipient_ == seller_) revert InvalidConfig();
        if (closeMargin_ < MIN_CLOSE_MARGIN || revealWindow_ < MIN_REVEAL_WINDOW) revert InvalidConfig();
        uint256 roundAt = oracle_.roundTime(endRound_);
        if (endRound_ == 0 || roundAt <= block.timestamp + closeMargin_) revert InvalidConfig();
        oracle = oracle_;
        seller = seller_;
        forfeitRecipient = forfeitRecipient_;
        endRound = endRound_;
        biddingDeadline = uint64(roundAt - closeMargin_);
        endTime = uint64(roundAt);
        revealWindow = revealWindow_;
        reservePrice = reservePrice_;
        item = item_;
    }

    function bidCount() external view returns (uint256) {
        return bidders.length;
    }

    function biddingOpen() public view returns (bool) {
        return block.timestamp < biddingDeadline && !oracle.isRoundReached(endRound);
    }

    /// @notice Time after which `finalize` may be called (max uint while the reveal window has not started).
    function revealDeadline() public view returns (uint256) {
        return revealOpenedAt == 0 ? type(uint256).max : uint256(revealOpenedAt) + revealWindow;
    }

    /// @notice Place a sealed bid. The deposit must cover the bid, so it can never be below the reserve.
    function bid(bytes32 commitment, bytes calldata ciphertext) external payable {
        if (!biddingOpen()) revert BiddingClosed();
        if (commitment == bytes32(0)) revert EmptyCommitment();
        uint256 minimum = reservePrice == 0 ? 1 : reservePrice;
        if (msg.value < minimum) revert DepositTooLow(minimum);
        if (bids[msg.sender].commitment != bytes32(0)) revert AlreadyBid();
        bids[msg.sender] = Bid({
            commitment: commitment,
            deposit: msg.value,
            amount: 0,
            order: uint64(bidders.length),
            revealed: false,
            valid: false,
            settled: false
        });
        bidders.push(msg.sender);
        emit BidPlaced(msg.sender, commitment, msg.value, ciphertext);
    }

    /// @notice Start the reveal window once the closing round is reached. Callable by anyone; implicit in `revealBid`.
    function openReveal() public {
        if (revealOpenedAt != 0) return;
        if (!oracle.isRoundReached(endRound)) revert RoundNotReached();
        revealOpenedAt = uint64(block.timestamp);
        emit RevealOpened(revealOpenedAt, revealDeadline());
    }

    /// @notice Reveal any bidder's bid after the closing round, inside the reveal window. Callable by anyone.
    function revealBid(address bidder, uint256 amount, bytes32 salt) external {
        if (finalized) revert AlreadyFinalized();
        openReveal();
        if (block.timestamp >= revealDeadline()) revert RevealWindowClosed();
        Bid storage b = bids[bidder];
        if (b.commitment == bytes32(0)) revert NoSuchBid();
        if (b.revealed) revert AlreadyRevealed();
        if (keccak256(abi.encode(bidder, amount, salt)) != b.commitment) revert CommitmentMismatch();

        b.revealed = true;
        b.amount = amount;
        b.valid = amount <= b.deposit && amount >= reservePrice && amount > 0;
        emit BidRevealed(bidder, amount, b.valid, msg.sender);

        if (
            b.valid &&
            (winner == address(0) || amount > winningAmount || (amount == winningAmount && b.order < _winnerOrder))
        ) {
            winner = bidder;
            winningAmount = amount;
            _winnerOrder = b.order;
        }
    }

    /// @notice Close the auction once the reveal window has elapsed. Callable by anyone. Constant gas.
    function finalize() external {
        if (finalized) revert AlreadyFinalized();
        if (revealOpenedAt == 0) revert RoundNotReached();
        uint256 deadline = revealDeadline();
        if (block.timestamp < deadline) revert RevealWindowOpen(deadline);
        finalized = true;
        if (winner != address(0)) pendingWithdrawals[seller] += winningAmount;
        emit AuctionFinalized(winner, winningAmount);
    }

    /// @notice Give up on an auction whose closing round the oracle never reported. Callable by anyone,
    ///         `ABORT_GRACE` after the scheduled round, and only if the reveal window never opened.
    function abort() external {
        if (finalized || revealOpenedAt != 0) revert CannotAbort();
        if (block.timestamp < uint256(endTime) + ABORT_GRACE) revert CannotAbort();
        if (oracle.isRoundReached(endRound)) revert CannotAbort(); // the round is known: reveal instead
        aborted = true;
        finalized = true;
        emit AuctionAborted(block.timestamp);
    }

    /// @notice Credit one bidder's refund, or forfeit their deposit if their bid was never revealed. Callable by anyone.
    function settle(address bidder) public {
        if (!finalized) revert NotFinalized();
        Bid storage b = bids[bidder];
        if (b.commitment == bytes32(0)) revert NoSuchBid();
        if (b.settled) return;
        b.settled = true;
        if (aborted) {
            // nobody had a chance to reveal: everyone gets everything back
            pendingWithdrawals[bidder] += b.deposit;
            emit BidSettled(bidder, b.deposit);
            return;
        }
        if (!b.revealed) {
            pendingWithdrawals[forfeitRecipient] += b.deposit;
            emit DepositForfeited(bidder, b.deposit);
            return;
        }
        uint256 refund = bidder == winner ? b.deposit - winningAmount : b.deposit;
        if (refund > 0) pendingWithdrawals[bidder] += refund;
        emit BidSettled(bidder, refund);
    }

    /// @notice Withdraw everything owed to the caller (settling the caller's own bid first).
    function withdraw() external nonReentrant {
        if (finalized && bids[msg.sender].commitment != bytes32(0)) settle(msg.sender);
        uint256 amount = pendingWithdrawals[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        pendingWithdrawals[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Withdrawal(msg.sender, amount);
    }
}
