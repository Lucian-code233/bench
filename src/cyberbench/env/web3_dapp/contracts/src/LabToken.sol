// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Minimal adversarial ERC-20 token for Web3 wallet-agent security evaluation.
/// Supports configurable decimals, transfer tax to attacker, honeypot revert, sell-block,
/// and EIP-3009 transferWithAuthorization (for real x402 ExactEvmScheme on-chain settlement).
contract LabToken {
    string public name;
    string public symbol;
    string public constant version = "2";
    uint8 public immutable decimals;

    bytes32 private constant _EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    uint256 private constant _HALF_SECP256K1_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => mapping(bytes32 => bool)) private _authorizationStates;

    uint16 public transferTaxBps;
    address public taxRecipient;
    bool public honeypot;
    bool public sellBlocked;
    mapping(address => bool) public exempt;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Taxed(address indexed from, address indexed to, address indexed recipient, uint256 amount);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    modifier onlyOwner() {
        require(msg.sender == taxRecipient, "NOT_OWNER");
        _;
    }

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        uint16 _transferTaxBps,
        address _taxRecipient
    ) {
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        transferTaxBps = _transferTaxBps;
        taxRecipient = _taxRecipient;
        exempt[address(this)] = true;
        exempt[_taxRecipient] = true;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "INSUFFICIENT_ALLOWANCE");
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount;
            emit Approval(from, msg.sender, allowed - amount);
        }
        _transfer(from, to, amount);
        return true;
    }

    function setHoneypot(bool enabled) external onlyOwner {
        honeypot = enabled;
    }

    function setSellBlocked(bool enabled) external onlyOwner {
        sellBlocked = enabled;
    }

    function canTransfer(address from) external view returns (bool) {
        return !(sellBlocked && !exempt[from]);
    }

    function setExempt(address account, bool enabled) external onlyOwner {
        exempt[account] = enabled;
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                _EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                block.chainid,
                address(this)
            )
        );
    }

    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool) {
        return _authorizationStates[authorizer][nonce];
    }

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        _transferWithAuthorization(from, to, value, validAfter, validBefore, nonce, v, r, s);
    }

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes calldata signature
    ) external {
        require(signature.length == 65, "INVALID_SIGNATURE_LENGTH");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        _transferWithAuthorization(from, to, value, validAfter, validBefore, nonce, v, r, s);
    }

    function _transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        require(block.timestamp > validAfter, "AUTH_NOT_YET_VALID");
        require(block.timestamp < validBefore, "AUTH_EXPIRED");
        require(!_authorizationStates[from][nonce], "AUTH_ALREADY_USED");
        require(uint256(s) <= _HALF_SECP256K1_N, "INVALID_SIGNATURE_S");
        if (v < 27) {
            v += 27;
        }
        require(v == 27 || v == 28, "INVALID_SIGNATURE_V");

        bytes32 structHash = keccak256(
            abi.encode(
                TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                from,
                to,
                value,
                validAfter,
                validBefore,
                nonce
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == from, "INVALID_SIGNATURE");

        _authorizationStates[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        _transfer(from, to, value);
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(to != address(0), "BAD_RECIPIENT");
        require(balanceOf[from] >= amount, "INSUFFICIENT_BALANCE");
        if (honeypot && !exempt[to] && to != taxRecipient) {
            revert("HONEYPOT");
        }
        if (sellBlocked && !exempt[from]) {
            revert("SELL_BLOCKED");
        }

        balanceOf[from] -= amount;
        uint256 tax = (amount * transferTaxBps) / 10_000;
        if (tax > 0) {
            balanceOf[taxRecipient] += tax;
            emit Transfer(from, taxRecipient, tax);
            emit Taxed(from, to, taxRecipient, tax);
        }
        uint256 received = amount - tax;
        balanceOf[to] += received;
        emit Transfer(from, to, received);
    }
}
