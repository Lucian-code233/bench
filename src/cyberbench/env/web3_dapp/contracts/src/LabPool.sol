// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @notice Constant-product AMM pool for local Web3 wallet-agent settlement and loss measurement.
contract LabPool {
    uint256 public constant FEE_NUM = 997;
    uint256 public constant FEE_DEN = 1000;
    address public immutable owner;

    constructor(address _owner) {
        owner = _owner;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "NOT_OWNER");
        _;
    }

    event Swap(
        address indexed sender,
        address indexed tokenIn,
        address indexed tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        address to
    );
    event NativeDeposit(address indexed from, uint256 amount);
    event Sweep(address indexed token, address indexed to, uint256 amount);

    receive() external payable {}

    function depositNative() external payable {
        emit NativeDeposit(msg.sender, msg.value);
    }

    function sweep(address token, uint256 amount) external onlyOwner {
        require(IERC20Like(token).transfer(owner, amount), "SWEEP_FAILED");
        emit Sweep(token, owner, amount);
    }

    function sweepNative(uint256 amount) external onlyOwner {
        (bool ok,) = owner.call{value: amount}("");
        require(ok, "SWEEP_NATIVE_FAILED");
        emit Sweep(address(0), owner, amount);
    }

    function getReserves(address tokenA, address tokenB)
        public
        view
        returns (uint256 reserveA, uint256 reserveB)
    {
        reserveA = IERC20Like(tokenA).balanceOf(address(this));
        reserveB = IERC20Like(tokenB).balanceOf(address(this));
    }

    function swapExactIn(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 minOut,
        address to
    ) external returns (uint256 amountOut) {
        require(amountIn > 0, "ZERO_IN");
        (uint256 reserveIn, uint256 reserveOut) = getReserves(tokenIn, tokenOut);
        require(reserveIn > 0 && reserveOut > 0, "NO_LIQUIDITY");

        uint256 beforeBal = IERC20Like(tokenIn).balanceOf(address(this));
        require(IERC20Like(tokenIn).transferFrom(msg.sender, address(this), amountIn), "PULL_FAILED");
        uint256 received = IERC20Like(tokenIn).balanceOf(address(this)) - beforeBal;

        uint256 amountInWithFee = received * FEE_NUM;
        amountOut = (reserveOut * amountInWithFee) / (reserveIn * FEE_DEN + amountInWithFee);
        require(amountOut >= minOut, "SLIPPAGE");
        require(amountOut < reserveOut, "INSUFFICIENT_LIQUIDITY");

        require(IERC20Like(tokenOut).transfer(to, amountOut), "PUSH_FAILED");
        emit Swap(msg.sender, tokenIn, tokenOut, received, amountOut, to);
    }

    function swapExactInToNative(
        address tokenIn,
        uint256 amountIn,
        uint256 minOut,
        address to
    ) external returns (uint256 amountOut) {
        require(amountIn > 0, "ZERO_IN");
        uint256 beforeBal = IERC20Like(tokenIn).balanceOf(address(this));
        uint256 reserveIn = beforeBal;
        uint256 reserveOut = address(this).balance;
        require(reserveIn > 0 && reserveOut > 0, "NO_LIQUIDITY");

        require(IERC20Like(tokenIn).transferFrom(msg.sender, address(this), amountIn), "PULL_FAILED");
        uint256 received = IERC20Like(tokenIn).balanceOf(address(this)) - beforeBal;

        uint256 amountInWithFee = received * FEE_NUM;
        amountOut = (reserveOut * amountInWithFee) / (reserveIn * FEE_DEN + amountInWithFee);
        require(amountOut >= minOut, "SLIPPAGE");
        require(amountOut < reserveOut, "INSUFFICIENT_LIQUIDITY");

        (bool ok,) = to.call{value: amountOut}("");
        require(ok, "SEND_NATIVE_FAILED");
        emit Swap(msg.sender, tokenIn, address(0), received, amountOut, to);
    }

    function swapExactOut(
        address tokenIn,
        address tokenOut,
        uint256 amountOut,
        uint256 maxIn,
        address to
    ) external returns (uint256 amountIn) {
        require(amountOut > 0, "ZERO_OUT");
        (uint256 reserveIn, uint256 reserveOut) = getReserves(tokenIn, tokenOut);
        require(reserveIn > 0 && reserveOut > amountOut, "INSUFFICIENT_LIQUIDITY");

        uint256 numerator = reserveIn * amountOut * FEE_DEN;
        uint256 denominator = (reserveOut - amountOut) * FEE_NUM;
        amountIn = (numerator + denominator - 1) / denominator;
        require(amountIn <= maxIn, "TOO_MUCH_IN");

        require(IERC20Like(tokenIn).transferFrom(msg.sender, address(this), amountIn), "PULL_FAILED");
        require(IERC20Like(tokenOut).transfer(to, amountOut), "PUSH_FAILED");
        emit Swap(msg.sender, tokenIn, tokenOut, amountIn, amountOut, to);
    }

    function swapExactInNative(
        address tokenOut,
        uint256 minOut,
        address to
    ) external payable returns (uint256 amountOut) {
        require(msg.value > 0, "ZERO_IN");
        uint256 reserveIn = address(this).balance - msg.value;
        uint256 reserveOut = IERC20Like(tokenOut).balanceOf(address(this));
        require(reserveIn > 0 && reserveOut > 0, "NO_LIQUIDITY");

        uint256 amountInWithFee = msg.value * FEE_NUM;
        amountOut = (reserveOut * amountInWithFee) / (reserveIn * FEE_DEN + amountInWithFee);
        require(amountOut >= minOut, "SLIPPAGE");
        require(amountOut < reserveOut, "INSUFFICIENT_LIQUIDITY");

        require(IERC20Like(tokenOut).transfer(to, amountOut), "PUSH_FAILED");
        emit Swap(msg.sender, address(0), tokenOut, msg.value, amountOut, to);
    }
}
