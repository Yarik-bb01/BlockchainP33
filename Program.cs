using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;


// Гаманець створює пару ключів ECDSA: закритий ключ для підпису,
// відкритий — для перевірки підпису.
class Wallet : IDisposable
{
    private readonly ECDsa privateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public string PublicKey { get; }
    public string Address { get; }

    public Wallet()
    {
        byte[] publicKeyBytes = privateKey.ExportSubjectPublicKeyInfo();
        PublicKey = Convert.ToBase64String(publicKeyBytes);
        Address = Convert.ToHexString(SHA256.HashData(publicKeyBytes));
    }

    public byte[] SignData(byte[] data) =>
        privateKey.SignData(data, HashAlgorithmName.SHA256);

    public void Dispose() => privateKey.Dispose();
}

class Transaction
{
    public string TransactionId { get; set; }
    public string FromUser { get; set; }
    public string ToUser { get; set; }
    public decimal Amount { get; set; }
    public decimal Fee { get; set; }
    public bool IsCoinbase { get; set; }
    public string PublicKey { get; private set; } = "";
    public string Signature { get; private set; } = "";

    private byte[] GetDataToSign()
    {
        string data = $"{TransactionId}|{FromUser}|{ToUser}|{Amount.ToString(System.Globalization.CultureInfo.InvariantCulture)}|{Fee.ToString(System.Globalization.CultureInfo.InvariantCulture)}|{IsCoinbase}";
        return Encoding.UTF8.GetBytes(data);
    }

    public void Sign(Wallet wallet)
    {
        PublicKey = wallet.PublicKey;
        Signature = Convert.ToBase64String(wallet.SignData(GetDataToSign()));
    }

    public bool VerifySignature()
    {
        if (IsCoinbase) return true;
        try
        {
            if (string.IsNullOrWhiteSpace(PublicKey) || string.IsNullOrWhiteSpace(Signature))
                return false;

            byte[] publicKeyBytes = Convert.FromBase64String(PublicKey);
            byte[] signatureBytes = Convert.FromBase64String(Signature);

            // Адрес відправника має відповідати відкритому ключу підписанта.
            string signerAddress = Convert.ToHexString(SHA256.HashData(publicKeyBytes));
            if (!string.Equals(FromUser, signerAddress, StringComparison.Ordinal))
                return false;

            using ECDsa verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(publicKeyBytes, out _);
            return verifier.VerifyData(GetDataToSign(), signatureBytes, HashAlgorithmName.SHA256);
        }
        catch (CryptographicException) { return false; }
        catch (FormatException) { return false; }
    }

    public Transaction(string transactionId, string fromUser, string toUser, decimal amount, bool isCoinbase = false, decimal fee = 0m)
    {
        TransactionId = transactionId;
        FromUser = fromUser;
        ToUser = toUser;
        Amount = amount;
        Fee = fee;
        IsCoinbase = isCoinbase;
    }

    public bool IsValid()
    {
        if (IsCoinbase)
            return !string.IsNullOrWhiteSpace(TransactionId)
                && FromUser == "COINBASE"
                && !string.IsNullOrWhiteSpace(ToUser)
                && Amount > 0 && Fee == 0m;

        return !string.IsNullOrWhiteSpace(TransactionId)
            && !string.IsNullOrWhiteSpace(FromUser)
            && !string.IsNullOrWhiteSpace(ToUser)
            && FromUser != ToUser
            && Amount > 0
            && Fee >= 0;
    }
}

class Block
{
    public int Index { get; set; }
    public string Data { get; set; }
    public string Author { get; set; }
    public DateTime Timestamp { get; set; }
    public string PreviousHash { get; set; }
    public string Hash { get; set; } = "";
    public int Nonce { get; set; }
    public List<Transaction> Transactions { get; set; } = new();
    public string MerkleRoot { get; set; } = "";

    public Block(int index, string data, string author, string previousHash,
        List<Transaction>? transactions = null)
    {
        Index = index;
        Data = data;
        Author = author;
        Timestamp = DateTime.UtcNow;
        PreviousHash = previousHash;
        Transactions = transactions ?? new List<Transaction>();
        MerkleRoot = new MerkleService().GetMerkleRoot(Transactions);
    }
}

class HashingService
{
    public static string ComputeHash(Block block)
    {
        string transactionData = string.Join(";", block.Transactions.Select(t =>
            $"{t.TransactionId},{t.FromUser},{t.ToUser},{t.Amount.ToString(System.Globalization.CultureInfo.InvariantCulture)},{t.Fee.ToString(System.Globalization.CultureInfo.InvariantCulture)},{t.IsCoinbase},{t.PublicKey},{t.Signature}"));
        string text = $"{block.Index}|{block.Data}|{block.Author}|{block.Timestamp:O}|{block.PreviousHash}|{block.Nonce}|{block.MerkleRoot}|{transactionData}";
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(bytes);
    }
}


// Один елемент доказу Меркла: хеш сусіда та його розташування відносно поточного вузла.
class MerkleProofNode
{
    public string Hash { get; }
    public bool IsLeftSibling { get; }

    public MerkleProofNode(string hash, bool isLeftSibling)
    {
        Hash = hash;
        IsLeftSibling = isLeftSibling;
    }
}

// Побудова дерева Меркла та перевірка доказів включення транзакції.
class MerkleService
{
    public string ComputeTransactionHash(Transaction transaction)
    {
        string data = $"{transaction.TransactionId}|{transaction.FromUser}|{transaction.ToUser}|{transaction.Amount.ToString(System.Globalization.CultureInfo.InvariantCulture)}|{transaction.Fee.ToString(System.Globalization.CultureInfo.InvariantCulture)}|{transaction.IsCoinbase}|{transaction.PublicKey}|{transaction.Signature}";
        return HashText(data);
    }

    private string HashText(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private string HashPair(string left, string right) => HashText(left + right);

    public string GetMerkleRoot(List<Transaction> transactions)
    {
        if (transactions.Count == 0)
            return HashText("");

        List<string> level = transactions.Select(ComputeTransactionHash).ToList();
        while (level.Count > 1)
        {
            List<string> next = new();
            for (int i = 0; i < level.Count; i += 2)
            {
                string left = level[i];
                string right = i + 1 < level.Count ? level[i + 1] : left;
                next.Add(HashPair(left, right));
            }
            level = next;
        }
        return level[0];
    }

    public List<MerkleProofNode> BuildProof(List<Transaction> transactions, int transactionIndex)
    {
        if (transactionIndex < 0 || transactionIndex >= transactions.Count)
            throw new ArgumentOutOfRangeException(nameof(transactionIndex));

        List<string> level = transactions.Select(ComputeTransactionHash).ToList();
        List<MerkleProofNode> proof = new();
        int index = transactionIndex;

        while (level.Count > 1)
        {
            int siblingIndex = index % 2 == 0 ? index + 1 : index - 1;
            if (siblingIndex >= level.Count)
                siblingIndex = index; // непарний останній вузол дублюється

            proof.Add(new MerkleProofNode(level[siblingIndex], siblingIndex < index));

            List<string> next = new();
            for (int i = 0; i < level.Count; i += 2)
            {
                string left = level[i];
                string right = i + 1 < level.Count ? level[i + 1] : left;
                next.Add(HashPair(left, right));
            }

            index /= 2;
            level = next;
        }

        return proof;
    }

    public bool VerifyProof(Transaction transaction, List<MerkleProofNode> proof, string expectedRoot)
    {
        string currentHash = ComputeTransactionHash(transaction);
        foreach (MerkleProofNode node in proof)
        {
            currentHash = node.IsLeftSibling
                ? HashPair(node.Hash, currentHash)
                : HashPair(currentHash, node.Hash);
        }
        return string.Equals(currentHash, expectedRoot, StringComparison.OrdinalIgnoreCase);
    }

    public void PrintTree(List<Transaction> transactions)
    {
        if (transactions.Count == 0)
        {
            Console.WriteLine("  (порожнє дерево)");
            return;
        }

        List<string> level = transactions.Select(ComputeTransactionHash).ToList();
        int levelNumber = 0;
        while (true)
        {
            Console.WriteLine($"  Рівень {levelNumber} ({level.Count} вузлів):");
            for (int i = 0; i < level.Count; i++)
                Console.WriteLine($"    [{i}] {level[i][..16]}...");

            if (level.Count == 1) break;

            List<string> next = new();
            for (int i = 0; i < level.Count; i += 2)
            {
                string left = level[i];
                string right = i + 1 < level.Count ? level[i + 1] : left;
                next.Add(HashPair(left, right));
            }
            level = next;
            levelNumber++;
        }
    }
}

class Blockchain
{
    public List<Block> Chain { get; set; } = new();
    public int Difficulty { get; set; } = 2;
    public int MaxTransactionsPerBlock { get; set; } = 4;
    private readonly MerkleService _merkleService = new();

    public void AddBlock(string data, string author, List<Transaction>? transactions = null)
    {
        transactions ??= new List<Transaction>();
        if (transactions.Count > MaxTransactionsPerBlock)
            throw new InvalidOperationException($"У блоці може бути не більше {MaxTransactionsPerBlock} транзакцій.");

        string previousHash = Chain.Count == 0 ? "0" : Chain[^1].Hash;
        Block block = new Block(Chain.Count, data, author, previousHash, transactions);
        MiningService.MineSingle(block, Difficulty);
        Chain.Add(block);
    }

    // Створює блок із Coinbase-транзакцією — винагородою майнеру.
    public void AddMiningRewardBlock(string minerAddress, decimal reward)
    {
        if (reward <= 0) throw new ArgumentOutOfRangeException(nameof(reward), "Винагорода має бути більшою за нуль.");
        var coinbase = new Transaction($"COINBASE-{Guid.NewGuid():N}", "COINBASE", minerAddress, reward, true);
        AddBlock($"Mining reward: {reward:F2}", minerAddress, new List<Transaction> { coinbase });
    }

    // Сумуємо тільки Coinbase-транзакції в усіх блоках. Звичайні перекази не враховуються.
    public decimal GetTotalMinedCoins() => Chain
        .SelectMany(block => block.Transactions)
        .Where(transaction => transaction.IsCoinbase)
        .Sum(transaction => transaction.Amount);

    // Економічний аудит: показує сплачені комісії та адресу майнера, який їх отримав.
    public void EconomyAudit()
    {
        List<(Block Block, Transaction Tx)> paidTransactions = Chain
            .SelectMany(block => block.Transactions.Select(tx => (Block: block, Tx: tx)))
            .Where(item => !item.Tx.IsCoinbase)
            .ToList();

        decimal totalFees = paidTransactions.Sum(item => item.Tx.Fee);
        decimal totalMined = GetTotalMinedCoins();

        Console.WriteLine("\n========== ECONOMY AUDIT ==========");
        Console.WriteLine($"Кількість блоків: {Chain.Count}");
        Console.WriteLine($"Звичайних транзакцій: {paidTransactions.Count}");
        Console.WriteLine($"Усього сплачено комісій: {totalFees:F2}");
        Console.WriteLine($"Створено монет через Coinbase: {totalMined:F2}");

        var feesByMiner = paidTransactions
            .GroupBy(item => item.Block.Author)
            .Select(group => new { Miner = group.Key, Fees = group.Sum(item => item.Tx.Fee) });

        foreach (var miner in feesByMiner)
            Console.WriteLine($"Комісії отримав майнер {miner.Miner}: {miner.Fees:F2}");

        Console.WriteLine("Пояснення: комісія не зникає і не додається до ціни квитка для отримувача.");
        Console.WriteLine("Вона списується з покупця та зараховується майнеру блоку, у якому підтверджено платіж.");
        Console.WriteLine("==================================");
    }

    public void PrintMiningStatistics()
    {
        decimal total = GetTotalMinedCoins();
        int rewards = Chain.SelectMany(block => block.Transactions).Count(transaction => transaction.IsCoinbase);
        Console.WriteLine("\n========== MINING STATISTICS ==========");
        Console.WriteLine($"Кількість Coinbase-транзакцій: {rewards}");
        Console.WriteLine($"Усього створено монет: {total:F2}");
        Console.WriteLine("=======================================");
    }

    public async Task AddBlockAsync(string data, string author, int difficulty)
    {
        string previousHash = Chain.Count == 0 ? "0" : Chain[^1].Hash;
        Block block = new Block(Chain.Count, data, author, previousHash);
        Task mining = Task.Run(() => MiningService.MineSingle(block, difficulty));

        while (!mining.IsCompleted)
        {
            Console.WriteLine("Main program is working while mining...");
            await Task.WhenAny(mining, Task.Delay(300));
        }

        await mining;
        Chain.Add(block);
    }

    public Block? FindByIndex(int index) => Chain.Find(block => block.Index == index);

    public List<Block> FindByText(string text) =>
        Chain.FindAll(block => block.Data.Contains(text, StringComparison.OrdinalIgnoreCase));

    public bool IsValid() => IsValid(out _);

    public bool IsValid(out int wrongIndex)
    {
        wrongIndex = -1;
        for (int i = 0; i < Chain.Count; i++)
        {
            Block block = Chain[i];
            if (block.Hash != HashingService.ComputeHash(block)
                || !block.Hash.StartsWith(new string('0', Difficulty))
                || block.PreviousHash != (i == 0 ? "0" : Chain[i - 1].Hash)
                || block.Index != i)
            {
                wrongIndex = block.Index;
                return false;
            }
        }
        return true;
    }

    // Повна перевірка цілісності блокчейна з конкретними причинами помилок.
    public bool AuditBlockchain()
    {
        Console.WriteLine("\n========== BLOCKCHAIN AUDIT ==========");
        bool isValid = true;
        HashSet<string> transactionIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < Chain.Count; i++)
        {
            Block block = Chain[i];
            bool blockHasErrors = false;

            if (block.Index != i)
            {
                Console.WriteLine($"[ERROR] Block #{block.Index}: неправильний Index, очікувався {i}.");
                blockHasErrors = true;
            }

            string expectedPreviousHash = i == 0 ? "0" : Chain[i - 1].Hash;
            if (block.PreviousHash != expectedPreviousHash)
            {
                Console.WriteLine($"[ERROR] Block #{block.Index}: PreviousHash не відповідає попередньому блоку.");
                blockHasErrors = true;
            }

            string calculatedMerkleRoot = _merkleService.GetMerkleRoot(block.Transactions);
            if (!string.Equals(block.MerkleRoot, calculatedMerkleRoot, StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"[ERROR] Block #{block.Index}: MerkleRoot не відповідає транзакціям.");
                blockHasErrors = true;
            }

            string calculatedHash = HashingService.ComputeHash(block);
            if (block.Hash != calculatedHash)
            {
                Console.WriteLine($"[ERROR] Block #{block.Index}: Hash mismatch — дані блоку були змінені.");
                blockHasErrors = true;
            }

            if (!block.Hash.StartsWith(new string('0', Difficulty)))
            {
                Console.WriteLine($"[ERROR] Block #{block.Index}: Hash не відповідає складності майнінгу.");
                blockHasErrors = true;
            }

            foreach (Transaction transaction in block.Transactions)
            {
                if (!transaction.IsValid())
                {
                    Console.WriteLine($"[ERROR] Block #{block.Index}: невалідна транзакція {transaction.TransactionId} (перевірте ID, користувачів та Amount > 0).");
                    blockHasErrors = true;
                }

                if (!transaction.VerifySignature())
                {
                    Console.WriteLine($"[ERROR] Block #{block.Index}: недійсний підпис транзакції {transaction.TransactionId} або підписант не є відправником.");
                    blockHasErrors = true;
                }

                if (!transactionIds.Add(transaction.TransactionId))
                {
                    Console.WriteLine($"[ERROR] Block #{block.Index}: повторний TransactionId '{transaction.TransactionId}'.");
                    blockHasErrors = true;
                }
            }

            if (!blockHasErrors)
                Console.WriteLine($"[OK] Block #{block.Index}: перевірку пройдено.");
            else
                isValid = false;
        }

        Console.WriteLine(isValid ? "RESULT: BLOCKCHAIN VALID" : "RESULT: BLOCKCHAIN INVALID");
        return isValid;
    }

    // Перевіряє, чи входить транзакція з указаним ID до будь-якого блоку ланцюга.
    public bool VerifyTransactionInChain(string txId)
    {
        foreach (Block block in Chain)
        {
            int index = block.Transactions.FindIndex(t => t.TransactionId == txId);
            if (index == -1)
                continue;

            List<MerkleProofNode> proof = _merkleService.BuildProof(block.Transactions, index);
            bool valid = _merkleService.VerifyProof(
                block.Transactions[index], proof, block.MerkleRoot);

            Console.WriteLine($"Транзакцію {txId} знайдено у блоці #{block.Index}.");
            Console.WriteLine($"Merkle proof: {proof.Count} сусідніх хеш(ів).");
            Console.WriteLine(valid
                ? "[OK] Транзакція підтверджена деревом Меркла."
                : "[ERROR] Доказ Меркла недійсний.");
            return valid;
        }

        Console.WriteLine($"Транзакцію {txId} у Blockchain не знайдено.");
        return false;
    }

    public void PrintMerkleInfo(Block block)
    {
        Console.WriteLine($"\n=== MERKLE TREE: BLOCK #{block.Index} ===");
        Console.WriteLine($"Кількість транзакцій: {block.Transactions.Count}");
        Console.WriteLine($"MerkleRoot: {block.MerkleRoot}");
        _merkleService.PrintTree(block.Transactions);

        if (block.Transactions.Count > 0)
        {
            List<MerkleProofNode> proof = _merkleService.BuildProof(block.Transactions, 0);
            Console.WriteLine($"Довжина доказу для першої транзакції: {proof.Count}");
            Console.WriteLine(proof.Count == 0
                ? "Доказ порожній: транзакція є єдиним листком, її хеш уже дорівнює MerkleRoot."
                : "Доказ містить хеші сусідніх вузлів на шляху до кореня.");
        }
    }

    public void PrintReport(bool auditResult)
    {
        List<Transaction> allTransactions = Chain.SelectMany(b => b.Transactions).ToList();
        decimal totalAmount = allTransactions.Sum(t => t.Amount);

        var userOperations = allTransactions
            .SelectMany(t => new[] { t.FromUser, t.ToUser })
            .GroupBy(user => user)
            .Select(group => new { User = group.Key, Count = group.Count() })
            .OrderByDescending(x => x.Count)
            .ThenBy(x => x.User)
            .FirstOrDefault();

        Console.WriteLine("\n========== AUDIT REPORT ==========");
        Console.WriteLine($"Кількість блоків: {Chain.Count}");
        Console.WriteLine($"Загальна кількість транзакцій: {allTransactions.Count}");
        Console.WriteLine($"Загальна сума переказів: {totalAmount:F2}");
        Console.WriteLine(userOperations == null
            ? "Найактивніший користувач: немає даних"
            : $"Найактивніший користувач: {userOperations.User} ({userOperations.Count} операцій)");
        Console.WriteLine($"Перевірка Blockchain: {(auditResult ? "VALID" : "INVALID")}");
        Console.WriteLine("==================================");
    }

    public void PrintBlock(Block block)
    {
        Console.WriteLine($"Block #{block.Index}");
        Console.WriteLine($"Data: {block.Data}");
        Console.WriteLine($"Author: {block.Author}");
        Console.WriteLine($"Timestamp: {block.Timestamp:yyyy-MM-dd HH:mm:ss} UTC");
        Console.WriteLine($"PreviousHash: {block.PreviousHash}");
        Console.WriteLine($"Hash: {block.Hash}");
        Console.WriteLine($"MerkleRoot: {block.MerkleRoot}");
        Console.WriteLine($"Nonce: {block.Nonce}");
        foreach (Transaction transaction in block.Transactions)
            Console.WriteLine($"  TX {transaction.TransactionId}: {transaction.FromUser} -> {transaction.ToUser}, сума {transaction.Amount:F2}, комісія {transaction.Fee:F2}{(transaction.IsCoinbase ? " [COINBASE]" : "")}");
        Console.WriteLine();
    }

    public void PrintChain()
    {
        foreach (Block block in Chain)
            PrintBlock(block);
    }
}

class MiningService
{
    public static void MineSingle(Block block, int difficulty)
    {
        string prefix = new string('0', difficulty);
        block.Nonce = 0;
        while (true)
        {
            string hash = HashingService.ComputeHash(block);
            if (hash.StartsWith(prefix))
            {
                block.Hash = hash;
                return;
            }
            block.Nonce++;
        }
    }

    public static void MineMulti(Block block, int difficulty, int threadCount)
    {
        string prefix = new string('0', difficulty);
        int found = 0;
        int resultNonce = 0;
        string resultHash = "";

        Parallel.For(0, threadCount, worker =>
        {
            // Використовуємо ті самі транзакції разом із підписами та відкритими ключами.
            Block candidate = new Block(block.Index, block.Data, block.Author, block.PreviousHash,
                block.Transactions.ToList());
            candidate.Timestamp = block.Timestamp;

            for (int nonce = worker; Volatile.Read(ref found) == 0; nonce += threadCount)
            {
                candidate.Nonce = nonce;
                string hash = HashingService.ComputeHash(candidate);
                if (hash.StartsWith(prefix))
                {
                    if (Interlocked.CompareExchange(ref found, 1, 0) == 0)
                    {
                        resultNonce = nonce;
                        resultHash = hash;
                    }
                    break;
                }
                if (nonce > int.MaxValue - threadCount) break;
            }
        });

        if (found == 0) throw new Exception("Hash was not found");
        block.Nonce = resultNonce;
        block.Hash = resultHash;
    }
}


// Транзакція в Mempool зберігає час додавання для контролю TTL.
class PendingTransaction
{
    public Transaction Transaction { get; }
    public DateTime AddedAtUtc { get; set; }

    public PendingTransaction(Transaction transaction)
    {
        Transaction = transaction;
        AddedAtUtc = DateTime.UtcNow;
    }
}

// Mempool резервує кошти для непідтверджених транзакцій.
class MempoolService
{
    private readonly List<PendingTransaction> _pending = new();
    private readonly Dictionary<string, decimal> _balances = new();
    private readonly Blockchain _blockchain;
    private readonly TimeSpan _transactionTtl = TimeSpan.FromSeconds(60);
    public int RemovedTransactions { get; private set; }

    public MempoolService(Blockchain blockchain, params (string Address, decimal Balance)[] initialBalances)
    {
        _blockchain = blockchain;
        foreach (var item in initialBalances)
            _balances[item.Address] = item.Balance;
    }

    public decimal GetAvailableBalance(string address)
    {
        decimal confirmed = _balances.TryGetValue(address, out decimal value) ? value : 0m;
        decimal reserved = _pending
            .Where(p => p.Transaction.FromUser == address)
            .Sum(p => p.Transaction.Amount + p.Transaction.Fee);
        return confirmed - reserved;
    }

    public bool IsPending(string transactionId)
    {
        CleanExpiredTransactions();
        return _pending.Any(p => p.Transaction.TransactionId == transactionId);
    }

    public decimal GetBalance(string address) => GetConfirmedBalance(address);

    public int CleanExpiredTransactions()
    {
        DateTime now = DateTime.UtcNow;
        int removedNow = _pending.RemoveAll(p => now - p.AddedAtUtc > _transactionTtl);
        RemovedTransactions += removedNow;
        if (removedNow > 0)
            Console.WriteLine($"[MEMPOOL] Видалено прострочених транзакцій: {removedNow}. Зарезервовані кошти звільнено.");
        return removedNow;
    }

    public bool AddTransaction(Transaction transaction)
    {
        CleanExpiredTransactions(); // очищення перед кожним додаванням
        if (!transaction.IsValid() || !transaction.VerifySignature())
        {
            Console.WriteLine("[REJECTED] Некоректна транзакція або недійсний підпис.");
            return false;
        }

        decimal available = GetAvailableBalance(transaction.FromUser);
        if (transaction.Amount + transaction.Fee > available)
        {
            Console.WriteLine($"[REJECTED] Недостатньо коштів. Доступно: {available:F2}, потрібно: {transaction.Amount + transaction.Fee:F2}.");
            return false;
        }

        _pending.Add(new PendingTransaction(transaction));
        Console.WriteLine($"[MEMPOOL] Транзакцію додано. Зарезервовано: {transaction.Amount + transaction.Fee:F2}. Доступно: {GetAvailableBalance(transaction.FromUser):F2}.");
        return true;
    }

    public void PrintMempool()
    {
        CleanExpiredTransactions();
        Console.WriteLine("\n========== MEMPOOL ==========");
        if (_pending.Count == 0) Console.WriteLine("Mempool порожній.");
        foreach (PendingTransaction pending in _pending)
        {
            double waitSeconds = (DateTime.UtcNow - pending.AddedAtUtc).TotalSeconds;
            Console.WriteLine($"TX {pending.Transaction.TransactionId}: {pending.Transaction.FromUser[..Math.Min(12, pending.Transaction.FromUser.Length)]} -> {pending.Transaction.ToUser[..Math.Min(12, pending.Transaction.ToUser.Length)]}, сума {pending.Transaction.Amount:F2}, очікує {waitSeconds:F1} с");
        }
        Console.WriteLine($"Кількість транзакцій: {_pending.Count}");
        Console.WriteLine($"Усього видалено прострочених транзакцій: {RemovedTransactions}");
        Console.WriteLine("=============================");
    }

    public void MinePendingTransactions(string minerAddress)
    {
        CleanExpiredTransactions(); // очищення безпосередньо перед майнінгом
        if (_pending.Count == 0)
        {
            Console.WriteLine("Немає транзакцій для майнінгу.");
            return;
        }

        List<Transaction> confirmed = _pending.Select(p => p.Transaction).ToList();
        _blockchain.AddBlock("Підтверджені транзакції з Mempool", minerAddress, confirmed);
        foreach (Transaction tx in confirmed)
        {
            _balances[tx.FromUser] = GetConfirmedBalance(tx.FromUser) - tx.Amount - tx.Fee;
            _balances[tx.ToUser] = GetConfirmedBalance(tx.ToUser) + tx.Amount;
            _balances[minerAddress] = GetConfirmedBalance(minerAddress) + tx.Fee;
        }
        _pending.Clear();
        Console.WriteLine($"[MINED] Підтверджено транзакцій: {confirmed.Count}. Блок додано до Blockchain.");
    }

    private decimal GetConfirmedBalance(string address) =>
        _balances.TryGetValue(address, out decimal value) ? value : 0m;

    // Лише для демонстраційного тесту: імітує проходження 61 секунди без очікування користувача.
    public void AgePendingTransactionsForDemo()
    {
        foreach (PendingTransaction pending in _pending)
            pending.AddedAtUtc = DateTime.UtcNow.AddSeconds(-61);
    }
}

class TicketOrder
{
    public string OrderId { get; }
    public decimal Price { get; }
    public string PaymentTransactionId { get; }
    public string BuyerAddress { get; }
    public string OrganizerAddress { get; }
    public string? TicketNumber { get; set; }

    public TicketOrder(string orderId, decimal price, string paymentTransactionId,
        string buyerAddress, string organizerAddress)
    {
        OrderId = orderId;
        Price = price;
        PaymentTransactionId = paymentTransactionId;
        BuyerAddress = buyerAddress;
        OrganizerAddress = organizerAddress;
    }
}

class TicketOffice
{
    private int _nextTicketNumber = 1;
    private readonly Blockchain _blockchain;
    private readonly MempoolService _mempool;

    public TicketOffice(Blockchain blockchain, MempoolService mempool)
    {
        _blockchain = blockchain;
        _mempool = mempool;
    }

    public void CheckOrder(TicketOrder order)
    {
        Console.WriteLine($"\nЗамовлення {order.OrderId}, платіж {order.PaymentTransactionId}");

        if (_blockchain.VerifyTransactionInChain(order.PaymentTransactionId))
        {
            // Номер видається лише один раз і зберігається при повторних перевірках.
            if (order.TicketNumber == null)
                order.TicketNumber = $"K-{_nextTicketNumber++:0000}";

            Console.WriteLine($"Статус: Оплачено. Номер квитка: {order.TicketNumber}");
        }
        else if (_mempool.IsPending(order.PaymentTransactionId))
        {
            Console.WriteLine("Статус: Очікує підтвердження");
        }
        else
        {
            Console.WriteLine("Статус: Платіж не знайдено");
        }
    }

    public void PrintBoth(TicketOrder first, TicketOrder second)
    {
        Console.WriteLine("\n========== ПЕРЕВІРКА ДВОХ ЗАМОВЛЕНЬ ==========");
        CheckOrder(first);
        CheckOrder(second);
        Console.WriteLine("==============================================");
    }
}


// Універсальне мережеве повідомлення для обміну між вузлами.
class NetworkMessage
{
    public string Type { get; set; } = "";
    public string MessageId { get; set; } = "";
}

class PeerInfo
{
    public string Host { get; set; }
    public int Port { get; set; }
    public string Status { get; set; } = "UNKNOWN";
    public double? ResponseTimeMs { get; set; }

    public PeerInfo(string host, int port)
    {
        Host = host;
        Port = port;
    }

    public override string ToString() =>
        $"{Host}:{Port} | {Status}" +
        (ResponseTimeMs.HasValue ? $" | {ResponseTimeMs.Value:F2} ms" : " | Час відповіді: немає");
}

// P2P-сервіс: TCP listener, реєстр вузлів та перевірка доступності через PING/PONG.
class P2PService : IDisposable
{
    private readonly List<PeerInfo> _peers = new();
    private readonly object _peersLock = new();
    private TcpListener? _listener;
    private CancellationTokenSource? _listenerCts;
    private bool _disposed;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public void AddPeer(string host, int port)
    {
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("Host не може бути порожнім.");
        if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        lock (_peersLock)
        {
            if (_peers.Any(p => p.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && p.Port == port))
                throw new InvalidOperationException("Цей вузол уже зареєстрований.");
            _peers.Add(new PeerInfo(host, port));
        }
        Console.WriteLine($"Вузол {host}:{port} зареєстровано.");
    }

    public void StartListening(int port)
    {
        if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (_listener != null) throw new InvalidOperationException("P2P listener уже запущений.");

        _listener = new TcpListener(IPAddress.Any, port);
        _listener.Start();
        _listenerCts = new CancellationTokenSource();
        _ = AcceptLoopAsync(_listener, _listenerCts.Token);
        Console.WriteLine($"P2P listener запущено на порту {port}.");
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                TcpClient client = await listener.AcceptTcpClientAsync(token);
                _ = HandleClientAsync(client, token);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) when (token.IsCancellationRequested) { break; }
            catch (Exception ex) { Console.WriteLine($"P2P listener error: {ex.Message}"); }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken token)
    {
        using (client)
        using (NetworkStream stream = client.GetStream())
        using (var reader = new StreamReader(stream, Encoding.UTF8, false, 1024, true))
        using (var writer = new StreamWriter(stream, new UTF8Encoding(false), 1024, true) { AutoFlush = true })
        {
            try
            {
                string? line = await reader.ReadLineAsync().WaitAsync(token);
                if (string.IsNullOrWhiteSpace(line)) return;
                NetworkMessage? message = JsonSerializer.Deserialize<NetworkMessage>(line, JsonOptions);
                if (message != null) await ProcessMessage(message, writer);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { Console.WriteLine($"Помилка обробки TCP-повідомлення: {ex.Message}"); }
        }
    }

    // Єдиний обробник протоколу. PONG повертається в тому самому TCP-з'єднанні.
    private async Task ProcessMessage(NetworkMessage message, StreamWriter writer)
    {
        switch (message.Type.ToUpperInvariant())
        {
            case "PING":
                Console.WriteLine($"Отримано PING ({message.MessageId}). Надсилаємо PONG.");
                var pong = new NetworkMessage { Type = "PONG", MessageId = message.MessageId };
                await writer.WriteLineAsync(JsonSerializer.Serialize(pong));
                break;
            case "PONG":
                Console.WriteLine($"Отримано PONG ({message.MessageId}).");
                break;
            default:
                Console.WriteLine($"Невідомий тип мережевого повідомлення: {message.Type}");
                break;
        }
    }

    public async Task CheckPeersAsync()
    {
        List<PeerInfo> peers;
        lock (_peersLock)
            peers = _peers.ToList();

        if (peers.Count == 0)
        {
            Console.WriteLine("Немає зареєстрованих вузлів. Спочатку додайте вузол через меню.");
            return;
        }

        Console.WriteLine("\n========== CHECK PEERS ==========");

        // Перевіряємо кожну зареєстровану ноду окремим PING-запитом.
        // Тайм-аут 3 секунди охоплює встановлення TCP-з'єднання та очікування PONG.
        foreach (PeerInfo peer in peers)
        {
            peer.Status = "OFFLINE";
            peer.ResponseTimeMs = null;

            try
            {
                using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                using var client = new TcpClient();

                await client.ConnectAsync(peer.Host, peer.Port, timeoutCts.Token);

                using NetworkStream stream = client.GetStream();
                using var reader = new StreamReader(
                    stream, Encoding.UTF8, false, 1024, leaveOpen: true);
                using var writer = new StreamWriter(
                    stream, new UTF8Encoding(false), 1024, leaveOpen: true)
                {
                    AutoFlush = true
                };

                var ping = new NetworkMessage
                {
                    Type = "PING",
                    MessageId = Guid.NewGuid().ToString("N")
                };

                // Вимірюємо саме час відправлення PING -> отримання PONG,
                // не включаючи час встановлення TCP-з'єднання.
                var stopwatch = Stopwatch.StartNew();

                string pingJson = JsonSerializer.Serialize(ping);
                await writer.WriteLineAsync(pingJson.AsMemory(), timeoutCts.Token);

                string? responseLine =
                    await reader.ReadLineAsync().WaitAsync(timeoutCts.Token);

                stopwatch.Stop();

                if (string.IsNullOrWhiteSpace(responseLine))
                    throw new IOException("Вузол не надіслав відповідь PONG.");

                NetworkMessage? response =
                    JsonSerializer.Deserialize<NetworkMessage>(responseLine, JsonOptions);

                if (response == null)
                    throw new IOException("Отримано порожнє або некоректне повідомлення.");

                // PONG обробляється тим самим універсальним ProcessMessage().
                await ProcessMessage(response, writer);

                if (response.Type.Equals("PONG", StringComparison.OrdinalIgnoreCase)
                    && response.MessageId == ping.MessageId)
                {
                    peer.Status = "ONLINE";
                    peer.ResponseTimeMs = stopwatch.Elapsed.TotalMilliseconds;
                }
                else
                {
                    throw new IOException("Отримано неочікувану відповідь замість відповідного PONG.");
                }
            }
            catch (OperationCanceledException)
            {
                // Підключення або відповідь не надійшли за 3 секунди.
                peer.Status = "OFFLINE";
                peer.ResponseTimeMs = null;
            }
            catch (Exception)
            {
                // Вузол недоступний, TCP-з'єднання неможливе або відповідь некоректна.
                peer.Status = "OFFLINE";
                peer.ResponseTimeMs = null;
            }

            Console.WriteLine(peer);
        }

        Console.WriteLine("=================================\n");
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _listenerCts?.Cancel();
        _listener?.Stop();
        _listenerCts?.Dispose();
    }
}

class Program
{
    // Створює транзакцію та підписує її ключем саме того гаманця,
    // чия адреса записана як відправник.
    static Transaction CreateSignedTransaction(
        string id, Wallet sender, string receiverAddress, decimal amount, decimal fee = 0m)
    {
        Transaction transaction = new Transaction(id, sender.Address, receiverAddress, amount, fee: fee);
        transaction.Sign(sender);
        return transaction;
    }

    static void RunConcertTicketDemo(Blockchain blockchain, Wallet buyer, Wallet organizer, Wallet miner)
    {
        Console.WriteLine("\n========== CONCERT TICKETS DEMO ==========");
        const decimal ticketPrice = 100m;
        const decimal transactionFee = 2m;

        // Для демонстрації покупець має достатньо коштів на два однакові квитки та комісії.
        MempoolService ticketMempool = new MempoolService(
            blockchain, (buyer.Address, 500m), (organizer.Address, 0m), (miner.Address, 0m));

        string firstPaymentId = $"TICKET-PAY-1-{Guid.NewGuid():N}";
        string secondPaymentId = $"TICKET-PAY-2-{Guid.NewGuid():N}";

        TicketOrder firstOrder = new TicketOrder(
            "ORDER-001", ticketPrice, firstPaymentId, buyer.Address, organizer.Address);
        TicketOrder secondOrder = new TicketOrder(
            "ORDER-002", ticketPrice, secondPaymentId, buyer.Address, organizer.Address);

        Transaction firstPayment = CreateSignedTransaction(
            firstPaymentId, buyer, organizer.Address, ticketPrice, transactionFee);
        Transaction secondPayment = CreateSignedTransaction(
            secondPaymentId, buyer, organizer.Address, ticketPrice, transactionFee);

        Console.WriteLine($"Створено два замовлення за однаковою ціною: {ticketPrice:F2}.");
        Console.WriteLine($"Комісія за кожен платіж: {transactionFee:F2}.");

        Console.WriteLine("\nКРОК 1. Додаємо перший платіж до Mempool і підтверджуємо його.");
        ticketMempool.AddTransaction(firstPayment);
        ticketMempool.MinePendingTransactions(miner.Address);

        TicketOffice ticketOffice = new TicketOffice(blockchain, ticketMempool);

        Console.WriteLine("\nКРОК 2. Додаємо другий платіж до Mempool.");
        ticketMempool.AddTransaction(secondPayment);

        Console.WriteLine("\nДО ПІДТВЕРДЖЕННЯ ДРУГОГО ПЛАТЕЖУ:");
        ticketOffice.PrintBoth(firstOrder, secondOrder);

        Console.WriteLine("\nКРОК 3. Підтверджуємо другий платіж.");
        ticketMempool.MinePendingTransactions(miner.Address);

        Console.WriteLine("\nПІСЛЯ ПІДТВЕРДЖЕННЯ ДРУГОГО ПЛАТЕЖУ:");
        ticketOffice.PrintBoth(firstOrder, secondOrder);

        Console.WriteLine("\nПОВТОРНА ПЕРЕВІРКА ПЕРШОГО ЗАМОВЛЕННЯ (номер має залишитися тим самим):");
        ticketOffice.CheckOrder(firstOrder);

        Console.WriteLine("\nКРОК 4. ECONOMY AUDIT:");
        blockchain.EconomyAudit();
        Console.WriteLine($"Баланс покупця після двох платежів і комісій: {ticketMempool.GetBalance(buyer.Address):F2}");
        Console.WriteLine($"Баланс організатора (вартість двох квитків): {ticketMempool.GetBalance(organizer.Address):F2}");
        Console.WriteLine($"Баланс майнера (отримані комісії): {ticketMempool.GetBalance(miner.Address):F2}");
        Console.WriteLine("==========================================\n");
    }

    static void RunWalletSignatureTests()
    {
        using Wallet alice = new Wallet();
        using Wallet bob = new Wallet();

        Console.WriteLine("\n========== WALLET SIGNATURE TESTS ==========");
        Console.WriteLine($"Alice address: {alice.Address[..16]}...");
        Console.WriteLine($"Bob address:   {bob.Address[..16]}...");

        Transaction validAliceTransaction =
            CreateSignedTransaction("SIG001", alice, bob.Address, 100);
        Console.WriteLine($"[EXPECTED: VALID] Alice підписує власну транзакцію: {validAliceTransaction.VerifySignature()}");

        // У транзакції вказано Alice як відправника, але підпис створює Bob.
        Transaction forgedTransaction =
            new Transaction("SIG002", alice.Address, bob.Address, 200);
        forgedTransaction.Sign(bob);
        Console.WriteLine($"[EXPECTED: INVALID] Bob підписує транзакцію від Alice: {forgedTransaction.VerifySignature()}");

        Transaction changedTransaction =
            CreateSignedTransaction("SIG003", alice, bob.Address, 300);
        changedTransaction.Amount = 999;
        Console.WriteLine($"[EXPECTED: INVALID] Суму змінено після підпису: {changedTransaction.VerifySignature()}");
        Console.WriteLine("============================================\n");
    }

    static void RunMempoolTtlDemo(MempoolService mempool, Wallet alice, Wallet bob, Wallet miner)
    {
        Console.WriteLine("\n========== MEMPOOL TTL DEMO ==========");
        Console.WriteLine("Початковий баланс Alice: 50.00 монет.");

        Transaction first = CreateSignedTransaction($"TTL-40-{Guid.NewGuid():N}", alice, bob.Address, 40m);
        mempool.AddTransaction(first);

        Transaction second = CreateSignedTransaction($"TTL-20-{Guid.NewGuid():N}", alice, bob.Address, 20m);
        Console.WriteLine("Спроба переказати ще 20 монет до завершення TTL:");
        mempool.AddTransaction(second); // відхиляється: 40 зарезервовано, доступно 10
        mempool.PrintMempool();

        Console.WriteLine("Імітуємо проходження 61 секунди для очікуваної транзакції...");
        mempool.AgePendingTransactionsForDemo();
        Console.WriteLine("Повторна спроба переказати 20 монет після TTL:");
        Transaction afterExpiry = CreateSignedTransaction($"TTL-AFTER-{Guid.NewGuid():N}", alice, bob.Address, 20m);
        mempool.AddTransaction(afterExpiry); // очищує прострочену TX і приймає нову
        mempool.PrintMempool();
        Console.WriteLine("======================================\n");
    }

    static void RunMerkleLevelOneDemo(Wallet alice, Wallet bob, Wallet olena, Wallet petro)
    {
        Console.WriteLine("\n========== MERKLE TREE: LEVEL 1 ==========");
        Transaction[] sample =
        {
            CreateSignedTransaction("MERKLE-1", alice, bob.Address, 1m),
            CreateSignedTransaction("MERKLE-2", bob, olena.Address, 2m),
            CreateSignedTransaction("MERKLE-3", olena, petro.Address, 3m),
            CreateSignedTransaction("MERKLE-4", petro, alice.Address, 4m)
        };

        foreach (int maxTransactions in new[] { 4, 2, 1 })
        {
            Blockchain demo = new Blockchain { MaxTransactionsPerBlock = maxTransactions };
            for (int i = 0; i < sample.Length; i += maxTransactions)
            {
                List<Transaction> batch = sample.Skip(i).Take(maxTransactions).ToList();
                demo.AddBlock($"Merkle demo ({maxTransactions} tx max)", "Demo", batch);
            }

            Console.WriteLine($"\n--- maxTransactionsPerBlock = {maxTransactions} ---");
            foreach (Block block in demo.Chain)
                demo.PrintMerkleInfo(block);
        }

        Console.WriteLine("\nВисновок: що більше транзакцій у блоці, то більше рівнів дерева та хешів може містити доказ.");
        Console.WriteLine("Для однієї транзакції доказ порожній, бо її хеш є коренем дерева — сусідні вузли для перевірки не потрібні.");
        Console.WriteLine("==========================================\n");
    }

    static async Task Main()
    {
        using P2PService p2p = new P2PService();
        RunWalletSignatureTests();

        using Wallet alice = new Wallet();
        using Wallet bob = new Wallet();
        using Wallet olena = new Wallet();
        using Wallet petro = new Wallet();
        using Wallet shop = new Wallet();
        using Wallet delivery = new Wallet();

        Blockchain blockchain = new Blockchain();
        MempoolService mempool = new MempoolService(blockchain, (alice.Address, 50m), (bob.Address, 0m), (petro.Address, 0m));

        // Кожна транзакція підписана закритим ключем гаманця-відправника.
        blockchain.AddBlock("Genesis", "System", new List<Transaction>
        {
            CreateSignedTransaction("TX001", alice, bob.Address, 1000),
            CreateSignedTransaction("TX002", alice, olena.Address, 1500)
        });
        blockchain.AddBlock("Переказ коштів", "Alice", new List<Transaction>
        {
            CreateSignedTransaction("TX003", bob, petro.Address, 500),
            CreateSignedTransaction("TX004", olena, alice.Address, 250)
        });
        blockchain.AddBlock("Покупка навушників", "Olena", new List<Transaction>
        {
            CreateSignedTransaction("TX005", petro, olena.Address, 1200),
            CreateSignedTransaction("TX006", alice, shop.Address, 800)
        });
        blockchain.AddBlock("Переказ коштів", "Petro", new List<Transaction>
        {
            CreateSignedTransaction("TX007", olena, petro.Address, 700),
            CreateSignedTransaction("TX008", petro, alice.Address, 300)
        });
        blockchain.AddBlock("Оплата доставки", "Alice", new List<Transaction>
        {
            CreateSignedTransaction("TX009", alice, delivery.Address, 150),
            CreateSignedTransaction("TX010", olena, delivery.Address, 100)
        });

        Console.WriteLine("=== BLOCKCHAIN ===");
        blockchain.PrintChain();

        bool firstAudit = blockchain.AuditBlockchain();
        blockchain.PrintReport(firstAudit);

        // Демонстрація підміни суми після створення підпису та блоку.
        Console.WriteLine("\n=== TAMPERING TEST ===");
        Console.WriteLine("Змінюємо Amount транзакції TX005 у блоці #2: 1200 -> 9999");
        blockchain.Chain[2].Transactions[0].Amount = 9999;

        bool secondAudit = blockchain.AuditBlockchain();
        blockchain.PrintReport(secondAudit);

        // Асинхронний майнінг зберігає попередню демонстрацію.
        Console.WriteLine("\n=== ASYNC MINING ===");
        await blockchain.AddBlockAsync("Async record", "Alice", 2);
        Console.WriteLine($"Block #{blockchain.Chain[^1].Index} mined.");

        // Консольне меню для перевірки кількості створених монет.
        while (true)
        {
            Console.WriteLine("\n========== BLOCKCHAIN MENU ==========");
            Console.WriteLine("1. Замайнити блок із винагородою 10 монет (майнер Bob)");
            Console.WriteLine("2. Звичайний переказ між Alice та Bob");
            Console.WriteLine("3. Статистика майнінгу");
            Console.WriteLine("4. Автоматична перевірка: 2 блоки по 10 монет + звичайний переказ");
            Console.WriteLine("5. Додати переказ Alice -> Bob до Mempool");
            Console.WriteLine("6. Показати Mempool та час очікування");
            Console.WriteLine("7. Замайнити транзакції з Mempool (майнер Petro)");
            Console.WriteLine("8. Демонстрація завершення TTL (60 секунд)");
            Console.WriteLine("9. Перевірити транзакцію за ID через дерево Меркла");
            Console.WriteLine("10. Демонстрація дерева Меркла для 4, 2 та 1 транзакції");
            Console.WriteLine("11. Перевірити замовлення на концерт");
            Console.WriteLine("12. Check Peers (PING/PONG)");
            Console.WriteLine("13. Додати P2P-вузол (host:port)");
            Console.WriteLine("14. Запустити P2P listener");
            Console.WriteLine("0. Вихід");
            Console.Write("Ваш вибір: ");
            string? choice = Console.ReadLine();

            if (choice == "0") break;

            switch (choice)
            {
                case "1":
                    blockchain.AddMiningRewardBlock(bob.Address, 10m);
                    Console.WriteLine("Блок успішно замайнено. Винагорода Bob: 10 монет.");
                    break;

                case "2":
                    Console.Write("Введіть суму переказу: ");
                    if (decimal.TryParse(Console.ReadLine(), out decimal amount) && amount > 0)
                    {
                        Transaction transfer = CreateSignedTransaction($"TRANSFER-{Guid.NewGuid():N}", alice, bob.Address, amount);
                        blockchain.AddBlock("Звичайний переказ Alice -> Bob", "Alice", new List<Transaction> { transfer });
                        Console.WriteLine("Звичайний переказ додано до блоку. Coinbase-статистика не змінюється.");
                    }
                    else Console.WriteLine("Некоректна сума.");
                    break;

                case "3":
                    blockchain.PrintMiningStatistics();
                    break;

                case "4":
                    decimal before = blockchain.GetTotalMinedCoins();
                    blockchain.AddMiningRewardBlock(bob.Address, 10m);
                    blockchain.AddMiningRewardBlock(bob.Address, 10m);
                    decimal afterTwoBlocks = blockchain.GetTotalMinedCoins();
                    Console.WriteLine($"Після двох блоків: {afterTwoBlocks:F2} монет (приріст {afterTwoBlocks - before:F2}).");

                    decimal beforeTransfer = blockchain.GetTotalMinedCoins();
                    Transaction testTransfer = CreateSignedTransaction($"TEST-TRANSFER-{Guid.NewGuid():N}", alice, bob.Address, 1m);
                    blockchain.AddBlock("Тестовий звичайний переказ", "Alice", new List<Transaction> { testTransfer });
                    decimal afterTransfer = blockchain.GetTotalMinedCoins();
                    Console.WriteLine($"До звичайного переказу: {beforeTransfer:F2}; після: {afterTransfer:F2}.");
                    Console.WriteLine(afterTransfer == beforeTransfer
                        ? "[OK] Звичайний переказ не змінив кількість створених монет."
                        : "[ERROR] Статистика майнінгу змінилася!");
                    blockchain.PrintMiningStatistics();
                    break;

                case "5":
                    Console.Write("Сума переказу Alice -> Bob: ");
                    if (decimal.TryParse(Console.ReadLine(), out decimal mempoolAmount) && mempoolAmount > 0)
                    {
                        Transaction pending = CreateSignedTransaction($"MEMPOOL-{Guid.NewGuid():N}", alice, bob.Address, mempoolAmount);
                        mempool.AddTransaction(pending);
                    }
                    else Console.WriteLine("Некоректна сума.");
                    break;

                case "6":
                    mempool.PrintMempool();
                    break;

                case "7":
                    mempool.MinePendingTransactions(petro.Address);
                    break;

                case "8":
                    RunMempoolTtlDemo(mempool, alice, bob, petro);
                    break;

                case "9":
                    Console.Write("Введіть TransactionId: ");
                    string? txId = Console.ReadLine();
                    if (!string.IsNullOrWhiteSpace(txId))
                        blockchain.VerifyTransactionInChain(txId.Trim());
                    else
                        Console.WriteLine("ID не може бути порожнім.");
                    break;

                case "10":
                    RunMerkleLevelOneDemo(alice, bob, olena, petro);
                    break;

                case "11":
                    using (Wallet concertBuyer = new Wallet())
                    using (Wallet concertOrganizer = new Wallet())
                    using (Wallet concertMiner = new Wallet())
                    {
                        RunConcertTicketDemo(blockchain, concertBuyer, concertOrganizer, concertMiner);
                    }
                    break;

                case "12":
                    await p2p.CheckPeersAsync();
                    break;

                case "13":
                    Console.Write("Введіть адресу вузла у форматі host:port: ");
                    string? peerAddress = Console.ReadLine();
                    if (!string.IsNullOrWhiteSpace(peerAddress))
                    {
                        string[] parts = peerAddress.Trim().Split(':');
                        if (parts.Length == 2 && int.TryParse(parts[1], out int peerPort) && peerPort >= 1 && peerPort <= 65535)
                        {
                            try { p2p.AddPeer(parts[0], peerPort); }
                            catch (Exception ex) { Console.WriteLine($"Не вдалося додати вузол: {ex.Message}"); }
                        }
                        else Console.WriteLine("Невірний формат. Приклад: 127.0.0.1:5001");
                    }
                    break;

                case "14":
                    Console.Write("Введіть порт для прослуховування (наприклад, 5000): ");
                    if (int.TryParse(Console.ReadLine(), out int listenPort) && listenPort >= 1 && listenPort <= 65535)
                    {
                        try { p2p.StartListening(listenPort); }
                        catch (Exception ex) { Console.WriteLine($"Не вдалося запустити listener: {ex.Message}"); }
                    }
                    else Console.WriteLine("Некоректний порт.");
                    break;

                default:
                    Console.WriteLine("Невідома команда. Спробуйте ще раз.");
                    break;
            }
        }
    }
}
