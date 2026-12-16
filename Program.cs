using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.IO;


class Wallet : IDisposable
{
    private readonly ECDsa privateKey;

    public string PublicKey { get; }
    public string Address { get; }

    // Створення нового гаманця
    public Wallet()
    {
        privateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        PublicKey = Convert.ToBase64String(
            privateKey.ExportSubjectPublicKeyInfo());

        Address = Convert.ToHexString(
            SHA256.HashData(privateKey.ExportSubjectPublicKeyInfo()));
    }

    // Відновлення гаманця із закритого ключа
    public Wallet(string savedPrivateKey)
    {
        privateKey = ECDsa.Create();

        byte[] keyBytes = Convert.FromBase64String(savedPrivateKey);
        privateKey.ImportPkcs8PrivateKey(keyBytes, out _);

        PublicKey = Convert.ToBase64String(
            privateKey.ExportSubjectPublicKeyInfo());

        Address = Convert.ToHexString(
            SHA256.HashData(privateKey.ExportSubjectPublicKeyInfo()));
    }

    // Експорт закритого ключа для локального збереження
    public string ExportPrivateKey()
    {
        return Convert.ToBase64String(
            privateKey.ExportPkcs8PrivateKey());
    }

    public byte[] SignData(byte[] data) =>
        privateKey.SignData(data, HashAlgorithmName.SHA256);

    public void Dispose() => privateKey.Dispose();
}


class WalletSaveData
{
    public List<string> PrivateKeys { get; set; } = new();
    public int ActiveWalletIndex { get; set; }
}

class WalletManager : IDisposable
{
    private readonly List<Wallet> _wallets = new();
    private int _activeWalletIndex = 0;

    public IReadOnlyList<Wallet> Wallets => _wallets;

    public Wallet ActiveWallet
    {
        get
        {
            if (_wallets.Count == 0)
                throw new InvalidOperationException("Немає гаманців.");

            return _wallets[_activeWalletIndex];
        }
    }

    public Wallet CreateWallet()
    {
        Wallet wallet = new Wallet();
        _wallets.Add(wallet);

        if (_wallets.Count == 1)
            _activeWalletIndex = 0;

        return wallet;
    }

    public bool SelectWallet(int index)
    {
        if (index < 0 || index >= _wallets.Count)
            return false;

        _activeWalletIndex = index;
        return true;
    }

    public void PrintWallets()
    {
        for (int i = 0; i < _wallets.Count; i++)
        {
            string active = i == _activeWalletIndex ? " [ACTIVE]" : "";

            Console.WriteLine(
                $"{i}. {_wallets[i].Address}{active}");
        }
    }

    public void SaveToFile(string filePath)
    {
        string? directory = Path.GetDirectoryName(filePath);

        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        WalletSaveData data = new WalletSaveData
        {
            PrivateKeys = _wallets
                .Select(w => w.ExportPrivateKey())
                .ToList(),

            ActiveWalletIndex = _activeWalletIndex
        };

        string json = JsonSerializer.Serialize(data,
            new JsonSerializerOptions { WriteIndented = true });

        string tempFile = filePath + ".tmp";

        File.WriteAllText(tempFile, json);
        File.Move(tempFile, filePath, true);
    }

    public bool LoadFromFile(string filePath)
    {
        if (!File.Exists(filePath))
            return false;

        List<Wallet> loadedWallets = new();

        try
        {
            string json = File.ReadAllText(filePath);

            WalletSaveData? data =
                JsonSerializer.Deserialize<WalletSaveData>(json);

            if (data == null || data.PrivateKeys == null ||
                data.ActiveWalletIndex < 0 ||
                (data.PrivateKeys.Count > 0 &&
                 data.ActiveWalletIndex >= data.PrivateKeys.Count))
                return false;

            foreach (string key in data.PrivateKeys)
            {
                Wallet wallet = new Wallet(key);
                loadedWallets.Add(wallet);
            }

            foreach (Wallet wallet in _wallets)
                wallet.Dispose();

            _wallets.Clear();
            _wallets.AddRange(loadedWallets);

            _activeWalletIndex = data.ActiveWalletIndex;

            return true;
        }
        catch (Exception ex)
        {
            foreach (Wallet wallet in loadedWallets)
                wallet.Dispose();

            Console.WriteLine($"Помилка завантаження гаманців: {ex.Message}");
            return false;
        }
    }

    public void Dispose()
    {
        foreach (Wallet wallet in _wallets)
            wallet.Dispose();

        _wallets.Clear();
    }
}


class Transaction
{
    public string TransactionId { get; set; } = "";
    public string FromUser { get; set; } = "";
    public string ToUser { get; set; } = "";
    public decimal Amount { get; set; }
    public decimal Fee { get; set; }
    public bool IsCoinbase { get; set; }

    public string PublicKey { get; set; } = "";
    public string Signature { get; set; } = "";

    // Для відновлення транзакцій із JSON
    public Transaction()
    {
    }

    public Transaction(
        string transactionId,
        string fromUser,
        string toUser,
        decimal amount,
        bool isCoinbase = false,
        decimal fee = 0m)
    {
        TransactionId = transactionId;
        FromUser = fromUser;
        ToUser = toUser;
        Amount = amount;
        IsCoinbase = isCoinbase;
        Fee = fee;
    }

    private string GetSigningData()
    {
        return $"{TransactionId}|{FromUser}|{ToUser}|" +
               $"{Amount.ToString(System.Globalization.CultureInfo.InvariantCulture)}|" +
               $"{Fee.ToString(System.Globalization.CultureInfo.InvariantCulture)}|" +
               $"{IsCoinbase}";
    }

    // Підпис транзакції гаманцем відправника
    public void Sign(Wallet wallet)
    {
        if (IsCoinbase)
            throw new InvalidOperationException(
                "Coinbase-транзакція не потребує підпису.");


        PublicKey = wallet.PublicKey;

        byte[] data = Encoding.UTF8.GetBytes(GetSigningData());
        Signature = Convert.ToBase64String(wallet.SignData(data));
    }

    // Перевірка цифрового підпису
    public bool VerifySignature()
    {
        if (IsCoinbase)
            return FromUser == "COINBASE" &&
                   !string.IsNullOrWhiteSpace(ToUser);

        try
        {
            if (string.IsNullOrWhiteSpace(PublicKey) ||
                string.IsNullOrWhiteSpace(Signature))
                return false;

            byte[] publicKeyBytes =
                Convert.FromBase64String(PublicKey);

            string address = Convert.ToHexString(
                SHA256.HashData(publicKeyBytes));

            if (!string.Equals(address, FromUser,
                StringComparison.OrdinalIgnoreCase))
                return false;

            using ECDsa publicKey = ECDsa.Create();
            publicKey.ImportSubjectPublicKeyInfo(
                publicKeyBytes, out _);

            byte[] data = Encoding.UTF8.GetBytes(GetSigningData());
            byte[] signatureBytes =
                Convert.FromBase64String(Signature);

            return publicKey.VerifyData(
                data, signatureBytes, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    // Перевірка основних параметрів транзакції
    public bool IsValid()
    {
        if (string.IsNullOrWhiteSpace(TransactionId) ||
            string.IsNullOrWhiteSpace(FromUser) ||
            string.IsNullOrWhiteSpace(ToUser))
            return false;

        if (Amount <= 0 || Fee < 0)
            return false;

        if (IsCoinbase)
            return FromUser == "COINBASE" &&
                   Fee == 0;

        return FromUser != ToUser;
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

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    // Зберігає Blockchain у JSON-файл.
    public void SaveToFile(string filePath)
    {
        string? directory = Path.GetDirectoryName(filePath);

        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        string json = JsonSerializer.Serialize(this, JsonOptions);

        string tempFile = filePath + ".tmp";
        File.WriteAllText(tempFile, json);
        File.Move(tempFile, filePath, true);
    }

    // Завантажує Blockchain із JSON-файлу.
    public bool LoadFromFile(string filePath)
    {
        if (!File.Exists(filePath))
            return false;

        try
        {
            string json = File.ReadAllText(filePath);

            Blockchain? loaded = JsonSerializer.Deserialize<Blockchain>(
                json, JsonOptions);

            if (loaded == null || !loaded.IsValid())
                return false;

            Chain = loaded.Chain;
            Difficulty = loaded.Difficulty;
            MaxTransactionsPerBlock = loaded.MaxTransactionsPerBlock;

            return true;
        }
        catch (Exception ex) when (
            ex is IOException ||
            ex is JsonException ||
            ex is UnauthorizedAccessException ||
            ex is ArgumentException)
        {
            Console.WriteLine($"Помилка завантаження Blockchain: {ex.Message}");
            return false;
        }
    }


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
    public Transaction Transaction { get; set; }
    public DateTime AddedAtUtc { get; set; }

    public PendingTransaction()
    {
        Transaction = null!;
    }

    public PendingTransaction(Transaction transaction)
    {
        Transaction = transaction;
        AddedAtUtc = DateTime.UtcNow;
    }
}



class MempoolSaveData
{
    public List<PendingTransaction> Pending { get; set; } = new();
    public Dictionary<string, decimal> Balances { get; set; } = new();
    public int RemovedTransactions { get; set; }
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
        if (transaction == null || !transaction.IsValid() || !transaction.VerifySignature())
        {
            Console.WriteLine("[REJECTED] Некоректна транзакція або недійсний підпис.");
            return false;
        }

        if (_pending.Any(p => p.Transaction.TransactionId == transaction.TransactionId))
        {
            Console.WriteLine($"[MEMPOOL] Транзакція {transaction.TransactionId} вже існує.");
            return false;
        }

        decimal available = GetAvailableBalance(transaction.FromUser);
        if (transaction.Amount + transaction.Fee > available)
        {
            Console.WriteLine($"[REJECTED] Недостатньо коштів. Доступно: {available:F2}, потрібно: {transaction.Amount + transaction.Fee:F2}.");
            return false;
        }

        _pending.Add(new PendingTransaction(transaction));
        Console.WriteLine($"[MEMPOOL] Додано TxId={transaction.TransactionId}. Зарезервовано: {transaction.Amount + transaction.Fee:F2}. Доступно: {GetAvailableBalance(transaction.FromUser):F2}.");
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

    public void SaveToFile(string filePath)
    {
        CleanExpiredTransactions();

        string? directory = Path.GetDirectoryName(filePath);

        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        MempoolSaveData data = new MempoolSaveData
        {
            Pending = _pending,
            Balances = _balances,
            RemovedTransactions = RemovedTransactions
        };

        string json = JsonSerializer.Serialize(data, new JsonSerializerOptions
        {
            WriteIndented = true
        });

        string tempFile = filePath + ".tmp";
        File.WriteAllText(tempFile, json);
        File.Move(tempFile, filePath, true);
    }

    public bool LoadFromFile(string filePath)
    {
        if (!File.Exists(filePath))
            return false;

        try
        {
            string json = File.ReadAllText(filePath);

            MempoolSaveData? data =
                JsonSerializer.Deserialize<MempoolSaveData>(json);

            if (data == null || data.Pending == null || data.Balances == null)
                return false;

            foreach (PendingTransaction pending in data.Pending)
            {
                if (pending.Transaction == null ||
                    !pending.Transaction.IsValid() ||
                    !pending.Transaction.VerifySignature())
                    return false;
            }

            _pending.Clear();
            _balances.Clear();

            _pending.AddRange(data.Pending);
            foreach (var balance in data.Balances)
                _balances[balance.Key] = balance.Value;

            RemovedTransactions = data.RemovedTransactions;

            CleanExpiredTransactions();
            return true;
        }
        catch (Exception ex) when (
            ex is IOException ||
            ex is JsonException ||
            ex is UnauthorizedAccessException ||
            ex is ArgumentException)
        {
            Console.WriteLine($"Помилка завантаження Mempool: {ex.Message}");
            return false;
        }
    }
    public List<Transaction> GetPendingTransactions()
    {
        CleanExpiredTransactions();
        return _pending.Select(p => p.Transaction).ToList();
    }

    public void ImportPendingTransactions(IEnumerable<Transaction> transactions)
    {
        foreach (var transaction in transactions)
        {
            if (!_pending.Any(p =>
                p.Transaction.TransactionId == transaction.TransactionId))
            {
                AddTransaction(transaction);
            }
        }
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

public class NetworkMessage
{
    public string Type { get; set; } = "";
    public string MessageId { get; set; } = Guid.NewGuid().ToString();
    public string? Payload { get; set; }

    public static NetworkMessage Create(string type, object? data = null)
    {
        return new NetworkMessage
        {
            Type = type,
            Payload = data == null ? null : JsonSerializer.Serialize(data)
        };
    }

    public T? GetPayload<T>()
    {
        if (string.IsNullOrWhiteSpace(Payload))
            return default;

        return JsonSerializer.Deserialize<T>(Payload);
    }
}

class PeerInfo
{
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Status { get; set; } = "UNKNOWN";
    public double? ResponseTimeMs { get; set; }

    public PeerInfo() { }

    public PeerInfo(string host, int port)
    {
        Host = host;
        Port = port;
    }

    public override string ToString() =>
        $"{Host}:{Port} | {Status}" +
        (ResponseTimeMs.HasValue
            ? $" | {ResponseTimeMs.Value:F2} ms"
            : " | Час відповіді: немає");
}

class P2PService : IDisposable
{
    private readonly List<PeerInfo> _peers = new List<PeerInfo>();
    private System.Net.Sockets.TcpListener? _listener;
    private Blockchain? _blockchain;
    private MempoolService? _mempool;

    public List<PeerInfo> Peers => _peers;

    public void AddPeer(string host, int port)
    {
        if (_peers.Any(p => p.Host == host && p.Port == port))
        {
            Console.WriteLine("Такий вузол вже існує.");
            return;
        }

        var peer = new PeerInfo(host, port)
        {
            Status = "UNKNOWN"
        };

        _peers.Add(peer);

        Console.WriteLine($"Додано вузол: {host}:{port}");
    }
    public void StartListening(int port, Blockchain blockchain, MempoolService mempool)
    {
        _blockchain = blockchain;
        _mempool = mempool;

        _listener = new System.Net.Sockets.TcpListener(
            System.Net.IPAddress.Any, port);

        _listener.Start();

        Console.WriteLine($"P2P-вузол запущено на порті {port}.");

        _ = Task.Run(async () =>
        {
            while (true)
            {
                try
                {
                    var client = await _listener.AcceptTcpClientAsync();
                    _ = HandleClientAsync(client);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Помилка P2P-сервера: " + ex.Message);
                }
            }
        });
    }


    private async Task HandleClientAsync(TcpClient client)
    {
        try
        {
            using (client)
            using (var stream = client.GetStream())
            using (var reader = new StreamReader(stream))
            using (var writer = new StreamWriter(stream) { AutoFlush = true })
            {
                string? line = await reader.ReadLineAsync();

                if (string.IsNullOrWhiteSpace(line))
                    return;

                var message =
                    System.Text.Json.JsonSerializer.Deserialize<NetworkMessage>(line);

                if (message == null)
                    return;

                NetworkMessage response;

                switch (message.Type)
                {
                    case "PING":
                        response = NetworkMessage.Create("PONG");
                        break;

                    case "GET_PEERS":
                        response = NetworkMessage.Create("PEERS", _peers);
                        break;

                    case "GET_CHAIN":
                        response = NetworkMessage.Create(
                            "CHAIN",
                            _blockchain?.Chain ?? new List<Block>());
                        break;

                    case "GET_MEMPOOL":
                        response = NetworkMessage.Create(
                            "MEMPOOL",
                            _mempool?.GetPendingTransactions() ?? new List<Transaction>());
                        break;

                    case "NEW_TRANSACTION":
                        var newTransaction = message.GetPayload<Transaction>();

                        if (newTransaction != null && _mempool != null)
                        {
                            bool alreadyKnown = _mempool.IsPending(newTransaction.TransactionId);
                            bool added = alreadyKnown || _mempool.AddTransaction(newTransaction);

                            if (added)
                            {
                                Console.WriteLine($"[P2P] Отримано TxId={newTransaction.TransactionId}; транзакція є в Mempool.");
                                response = NetworkMessage.Create("TX_ACCEPTED");
                            }
                            else
                            {
                                Console.WriteLine($"[P2P] Відхилено TxId={newTransaction.TransactionId}.");
                                response = NetworkMessage.Create("TX_REJECTED");
                            }
                        }
                        else
                        {
                            response = NetworkMessage.Create("TX_REJECTED");
                        }
                        break;

                    case "NEW_CHAIN":
                        var receivedChain = message.GetPayload<List<Block>>();

                        if (receivedChain != null)
                        {
                            var tempBlockchain = new Blockchain
                            {
                                Chain = receivedChain
                            };

                            if (tempBlockchain.IsValid() &&
                                _blockchain != null &&
                                receivedChain.Count > _blockchain.Chain.Count)
                            {
                                _blockchain.Chain = receivedChain;
                                response = NetworkMessage.Create("CHAIN_ACCEPTED");
                            }
                            else
                            {
                                response = NetworkMessage.Create("CHAIN_REJECTED");
                            }
                        }
                        else
                        {
                            response = NetworkMessage.Create("CHAIN_REJECTED");
                        }
                        break;

                    default:
                        response = NetworkMessage.Create("UNKNOWN");
                        break;
                }

                string json =
                    System.Text.Json.JsonSerializer.Serialize(response);

                await writer.WriteLineAsync(json);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine("Помилка обробки повідомлення: " + ex.Message);
        }
    }


    private async Task<NetworkMessage?> SendMessageAsync(
        PeerInfo peer, NetworkMessage message)
    {
        try
        {
            using var client = new System.Net.Sockets.TcpClient();

            await client.ConnectAsync(peer.Host, peer.Port);

            using var stream = client.GetStream();
            using var reader = new System.IO.StreamReader(stream);
            using var writer = new System.IO.StreamWriter(stream)
            {
                AutoFlush = true
            };

            string json =
                System.Text.Json.JsonSerializer.Serialize(message);

            await writer.WriteLineAsync(json);

            string? response = await reader.ReadLineAsync();

            if (string.IsNullOrWhiteSpace(response))
                return null;

            return System.Text.Json.JsonSerializer
                .Deserialize<NetworkMessage>(response);
        }
        catch
        {
            peer.Status = "OFFLINE";
            return null;
        }
    }

    public async Task CheckPeersAsync()
    {
        foreach (var peer in _peers)
        {
            var response = await SendMessageAsync(
                peer, NetworkMessage.Create("PING"));

            if (response?.Type == "PONG")
            {
                peer.Status = "ONLINE";
                Console.WriteLine($"{peer.Host}:{peer.Port} — ONLINE");
            }
            else
            {
                peer.Status = "OFFLINE";
                Console.WriteLine($"{peer.Host}:{peer.Port} — OFFLINE");
            }
        }
    }

    public async Task DiscoverPeersAsync()
    {
        foreach (var peer in _peers.ToList())
        {
            var response = await SendMessageAsync(
                peer, NetworkMessage.Create("GET_PEERS"));

            if (response == null || response.Type != "PEERS")
                continue;

            var discovered = response.GetPayload<List<PeerInfo>>();

            if (discovered == null)
                continue;

            foreach (var newPeer in discovered)
            {
                if (!_peers.Any(p =>
                    p.Host == newPeer.Host && p.Port == newPeer.Port))
                {
                    _peers.Add(newPeer);
                    Console.WriteLine(
                        $"Знайдено новий вузол: {newPeer.Host}:{newPeer.Port}");
                }
            }
        }
    }

    public async Task SyncBlockchainAsync(Blockchain blockchain)
    {
        foreach (var peer in _peers)
        {
            var response = await SendMessageAsync(
                peer, NetworkMessage.Create("GET_CHAIN"));

            if (response == null || response.Type != "CHAIN")
                continue;

            var receivedChain =
                response.GetPayload<List<Block>>();

            if (receivedChain == null ||
                receivedChain.Count <= blockchain.Chain.Count)
                continue;

            var oldChain = blockchain.Chain.ToList();

            blockchain.Chain.Clear();
            blockchain.Chain.AddRange(receivedChain);

            if (blockchain.IsValid())
            {
                Console.WriteLine(
                    $"Блокчейн синхронізовано з {peer.Host}:{peer.Port}.");
                return;
            }

            blockchain.Chain.Clear();
            blockchain.Chain.AddRange(oldChain);

            Console.WriteLine("Отриманий блокчейн не пройшов перевірку.");
        }

        Console.WriteLine("Не вдалося синхронізувати блокчейн.");
    }
    public async Task SyncMempoolAsync(MempoolService mempool)
    {
        foreach (var peer in _peers)
        {
            var response = await SendMessageAsync(
                peer,
                NetworkMessage.Create("GET_MEMPOOL"));

            if (response == null || response.Type != "MEMPOOL")
                continue;

            var transactions =
                response.GetPayload<List<Transaction>>();

            if (transactions == null)
                continue;

            mempool.ImportPendingTransactions(transactions);

            Console.WriteLine(
                $"Mempool синхронізовано з {peer.Host}:{peer.Port}");
        }
    }
    public async Task BroadcastTransactionAsync(Transaction transaction)
    {
        foreach (var peer in _peers)
        {
            var response = await SendMessageAsync(
                peer,
                NetworkMessage.Create("NEW_TRANSACTION", transaction));

            if (response?.Type == "TX_ACCEPTED")
            {
                Console.WriteLine(
                    $"[P2P] TxId={transaction.TransactionId} успішно передано вузлу {peer.Host}:{peer.Port}.");
            }
            else
            {
                Console.WriteLine(
                    $"[P2P] Вузол {peer.Host}:{peer.Port} не прийняв TxId={transaction.TransactionId}.");
            }
        }
    }
    public void SavePeers(string filePath)
    {
        string json = System.Text.Json.JsonSerializer.Serialize(
            _peers,
            new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

        File.WriteAllText(filePath, json);
        Console.WriteLine("Список P2P-вузлів збережено.");
    }
    public void LoadPeers(string filePath)
    {
        if (!File.Exists(filePath))
            return;

        try
        {
            string json = File.ReadAllText(filePath);

            var loadedPeers =
                System.Text.Json.JsonSerializer.Deserialize<List<PeerInfo>>(json);

            if (loadedPeers == null)
                return;

            foreach (var peer in loadedPeers)
            {
                if (!_peers.Any(p =>
                    p.Host == peer.Host && p.Port == peer.Port))
                {
                    _peers.Add(peer);
                }
            }

            Console.WriteLine($"Завантажено вузлів: {_peers.Count}.");
        }
        catch (Exception ex)
        {
            Console.WriteLine("Помилка завантаження вузлів: " + ex.Message);
        }
    }
    public async Task BroadcastBlockchainAsync(Blockchain blockchain)
    {
        foreach (var peer in _peers)
        {
            var response = await SendMessageAsync(
                peer,
                NetworkMessage.Create("NEW_CHAIN", blockchain.Chain));

            if (response?.Type == "CHAIN_ACCEPTED")
            {
                Console.WriteLine(
                    $"Блокчейн передано вузлу {peer.Host}:{peer.Port}");
            }
        }
    }
    public void Dispose()
    {
        try
        {
            _listener?.Stop();
            Console.WriteLine("P2P listener зупинено.");
        }
        catch (Exception ex)
        {
            Console.WriteLine("Помилка зупинки P2P: " + ex.Message);
        }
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


    static async Task Main(string[] args)
    {
        string nodeName = args.Length > 0 ? args[0] : "Default";
        string safeNodeName = string.Concat(nodeName.Where(char.IsLetterOrDigit));
        if (string.IsNullOrWhiteSpace(safeNodeName)) safeNodeName = "Default";

        using P2PService p2p = new P2PService();
        string peersFile = Path.Combine(AppContext.BaseDirectory, $"peers-{safeNodeName}.json");
        p2p.LoadPeers(peersFile);

        Console.WriteLine($"========== NODE {safeNodeName} ==========");

        // У кожного вузла окремі Blockchain та Mempool, але спільні тестові гаманці.
        string dataDirectory = Path.Combine(
            AppContext.BaseDirectory,
            safeNodeName == "Default" ? "NodeData" : $"NodeData-{safeNodeName}");

        Directory.CreateDirectory(dataDirectory);

        string sharedDataDirectory = Path.Combine(AppContext.BaseDirectory, "SharedData");
        Directory.CreateDirectory(sharedDataDirectory);
        string walletFile = Path.Combine(sharedDataDirectory, "wallets.json");

        // Переносимо старий файл гаманців, якщо він існував у NodeData.
        string legacyWalletFile = Path.Combine(AppContext.BaseDirectory, "NodeData", "wallets.json");
        if (!File.Exists(walletFile) && File.Exists(legacyWalletFile))
            File.Copy(legacyWalletFile, walletFile);

        string blockchainFile = Path.Combine(
            dataDirectory, "blockchain.json");

        string mempoolFile = Path.Combine(
            dataDirectory, "mempool.json");
        // Завантаження або створення гаманців
        using WalletManager walletManager = new WalletManager();

        bool walletsLoaded = walletManager.LoadFromFile(walletFile);

        if (!walletsLoaded)
        {
            Console.WriteLine("Створюємо нові гаманці.");

            for (int i = 0; i < 6; i++)
                walletManager.CreateWallet();

            walletManager.SaveToFile(walletFile);
        }

        // Перевіряємо, що є всі шість демонстраційних гаманців
        while (walletManager.Wallets.Count < 6)
            walletManager.CreateWallet();

        walletManager.SaveToFile(walletFile);

        Wallet alice = walletManager.Wallets[0];
        Wallet bob = walletManager.Wallets[1];
        Wallet olena = walletManager.Wallets[2];
        Wallet petro = walletManager.Wallets[3];
        Wallet shop = walletManager.Wallets[4];
        Wallet delivery = walletManager.Wallets[5];

        Console.WriteLine("\n========== WALLETS ==========");
        walletManager.PrintWallets();

        RunWalletSignatureTests();

        // Завантаження або створення Blockchain
        Blockchain blockchain = new Blockchain();

        bool blockchainLoaded =
            blockchain.LoadFromFile(blockchainFile);

        if (blockchainLoaded)
        {
            Console.WriteLine("\nBlockchain успішно відновлено.");
        }
        else
        {
            Console.WriteLine("\nСтворюємо новий Blockchain.");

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

            blockchain.SaveToFile(blockchainFile);
        }

        // Створення Mempool
        MempoolService mempool = new MempoolService(
            blockchain,
            (alice.Address, 50m),
            (bob.Address, 50m),
            (petro.Address, 0m));
        bool mempoolLoaded = mempool.LoadFromFile(mempoolFile);

        Console.WriteLine(mempoolLoaded
            ? "Mempool успішно відновлено."
            : "Mempool буде створено з нуля.");

        Console.WriteLine("\n=== BLOCKCHAIN ===");
        blockchain.PrintChain();

        bool firstAudit = blockchain.AuditBlockchain();
        blockchain.PrintReport(firstAudit);

        // Демонстрація підміни даних вимкнена,
        // щоб не псувати збережений Blockchain.

        // Асинхронний майнінг виконується лише під час першого запуску
        if (!blockchainLoaded)
        {
            Console.WriteLine("\n=== ASYNC MINING ===");

            await blockchain.AddBlockAsync(
                "Async record", "Alice", 2);

            Console.WriteLine(
                $"Block #{blockchain.Chain[^1].Index} mined.");

            blockchain.SaveToFile(blockchainFile);
        }

        // Головне меню
        while (true)
        {
            Console.WriteLine("\n========== BLOCKCHAIN MENU ==========");
            Console.WriteLine("1. Замайнити блок із винагородою 10 монет (майнер Bob)");
            Console.WriteLine("2. Звичайний переказ між Alice та Bob");
            Console.WriteLine("3. Статистика майнінгу");
            Console.WriteLine("4. Автоматична перевірка: 2 блоки по 10 монет + звичайний переказ");
            Console.WriteLine("5. Додати транзакцію Alice/Bob до Mempool і передати вузлам");
            Console.WriteLine("6. Показати Mempool та час очікування");
            Console.WriteLine("7. Замайнити транзакції з Mempool (майнер Petro)");
            Console.WriteLine("8. Демонстрація завершення TTL (60 секунд)");
            Console.WriteLine("9. Перевірити транзакцію за ID через дерево Меркла");
            Console.WriteLine("10. Демонстрація дерева Меркла для 4, 2 та 1 транзакції");
            Console.WriteLine("11. Перевірити замовлення на концерт");
            Console.WriteLine("12. Check Peers (PING/PONG)");
            Console.WriteLine("13. Додати P2P-вузол (host:port)");
            Console.WriteLine("14. Запустити P2P listener");
            Console.WriteLine("15. Автоматичне виявлення інших P2P-вузлів");
            Console.WriteLine("16. Синхронізувати блокчейн з іншими вузлами");
            Console.WriteLine("17. Синхронізувати Mempool з іншими вузлами");
            Console.WriteLine("0. Вихід");

            Console.Write("Ваш вибір: ");
            string? choice = Console.ReadLine();

            if (choice == "0")
            {
                blockchain.SaveToFile(blockchainFile);
                walletManager.SaveToFile(walletFile);
                mempool.SaveToFile(mempoolFile);

                Console.WriteLine("Дані збережено.");
                p2p.SavePeers(peersFile);
                break;
            }

            switch (choice)
            {
                case "1":
                    blockchain.AddMiningRewardBlock(bob.Address, 10m);
                    await p2p.BroadcastBlockchainAsync(blockchain);
                    blockchain.SaveToFile(blockchainFile);
                    Console.WriteLine(
                        "Блок успішно замайнено. Винагорода Bob: 10 монет.");
                    break;

                case "2":
                    Console.Write("Введіть суму переказу: ");

                    if (decimal.TryParse(Console.ReadLine(), out decimal amount)
                        && amount > 0)
                    {
                        Transaction transfer = CreateSignedTransaction(
                            $"TRANSFER-{Guid.NewGuid():N}",
                            alice, bob.Address, amount);

                        blockchain.AddBlock(
                            "Звичайний переказ Alice -> Bob",
                            "Alice",
                            new List<Transaction> { transfer });
                        await p2p.BroadcastBlockchainAsync(blockchain);

                        Console.WriteLine("Звичайний переказ додано до блоку.");
                    }
                    else
                    {
                        Console.WriteLine("Некоректна сума.");
                    }
                    break;

                case "3":
                    blockchain.PrintMiningStatistics();
                    break;

                case "4":
                    decimal before = blockchain.GetTotalMinedCoins();

                    blockchain.AddMiningRewardBlock(bob.Address, 10m);
                    blockchain.AddMiningRewardBlock(bob.Address, 10m);

                    decimal afterTwoBlocks =
                        blockchain.GetTotalMinedCoins();

                    Console.WriteLine(
                        $"Після двох блоків: {afterTwoBlocks:F2} монет " +
                        $"(приріст {afterTwoBlocks - before:F2}).");

                    decimal beforeTransfer =
                        blockchain.GetTotalMinedCoins();

                    Transaction testTransfer = CreateSignedTransaction(
                        $"TEST-TRANSFER-{Guid.NewGuid():N}",
                        alice, bob.Address, 1m);

                    blockchain.AddBlock(
                        "Тестовий звичайний переказ",
                        "Alice",
                        new List<Transaction> { testTransfer });

                    decimal afterTransfer =
                        blockchain.GetTotalMinedCoins();

                    Console.WriteLine(
                        $"До звичайного переказу: {beforeTransfer:F2}; " +
                        $"після: {afterTransfer:F2}.");

                    Console.WriteLine(
                        afterTransfer == beforeTransfer
                            ? "[OK] Звичайний переказ не змінив кількість створених монет."
                            : "[ERROR] Статистика майнінгу змінилася!");

                    await p2p.BroadcastBlockchainAsync(blockchain);
                    blockchain.PrintMiningStatistics();
                    break;

                case "5":
                    Console.Write("Відправник (1 - Alice, 2 - Bob): ");
                    string? senderChoice = Console.ReadLine();
                    Wallet senderWallet = senderChoice == "2" ? bob : alice;
                    Wallet receiverWallet = senderChoice == "2" ? alice : bob;

                    Console.Write($"Сума переказу { (senderChoice == "2" ? "Bob -> Alice" : "Alice -> Bob") }: ");

                    if (decimal.TryParse(
                        Console.ReadLine(),
                        out decimal mempoolAmount) && mempoolAmount > 0)
                    {
                        Transaction pending = CreateSignedTransaction(
                            $"P2P-{Guid.NewGuid():N}",
                            senderWallet,
                            receiverWallet.Address,
                            mempoolAmount);

                        if (mempool.AddTransaction(pending))
                        {
                            Console.WriteLine($"[LOCAL] Створено TxId={pending.TransactionId}; додано до Mempool.");
                            await p2p.BroadcastTransactionAsync(pending);
                        }
                    }
                    else
                    {
                        Console.WriteLine("Некоректна сума.");
                    }
                    break;

                case "6":
                    mempool.PrintMempool();
                    break;

                case "7":
                    mempool.MinePendingTransactions(petro.Address);
                    await p2p.BroadcastBlockchainAsync(blockchain);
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
                        RunConcertTicketDemo(
                            blockchain,
                            concertBuyer,
                            concertOrganizer,
                            concertMiner);
                    }
                    break;

                case "12":
                    await p2p.CheckPeersAsync();
                    break;

                case "15":
                    await p2p.DiscoverPeersAsync();
                    break;

                case "13":
                    Console.Write(
                        "Введіть адресу вузла у форматі host:port: ");

                    string? peerAddress = Console.ReadLine();

                    if (!string.IsNullOrWhiteSpace(peerAddress))
                    {
                        string[] parts = peerAddress.Trim().Split(':');

                        if (parts.Length == 2 &&
                            int.TryParse(parts[1], out int peerPort) &&
                            peerPort >= 1 && peerPort <= 65535)
                        {
                            try
                            {
                                p2p.AddPeer(parts[0], peerPort);
                                p2p.SavePeers(peersFile);
                            }
                            catch (Exception ex)
                            {
                                Console.WriteLine(
                                    $"Не вдалося додати вузол: {ex.Message}");
                            }
                        }
                        else
                        {
                            Console.WriteLine(
                                "Невірний формат. Приклад: 127.0.0.1:5001");
                        }
                    }
                    break;

                case "14":
                    Console.Write(
                        "Введіть порт для прослуховування (наприклад, 5000): ");

                    if (int.TryParse(Console.ReadLine(), out int listenPort) &&
                        listenPort >= 1 && listenPort <= 65535)
                    {
                        try
                        {
                            p2p.StartListening(listenPort, blockchain, mempool);
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine(
                                $"Не вдалося запустити listener: {ex.Message}");
                        }
                    }
                    else
                    {
                        Console.WriteLine("Некоректний порт.");
                    }
                    break;
                case "16":
                    await p2p.SyncBlockchainAsync(blockchain);
                    blockchain.SaveToFile(blockchainFile);
                    Console.WriteLine("Синхронізацію блокчейна завершено.");
                    break;

                case "17":
                    await p2p.SyncMempoolAsync(mempool);
                    break;
                default:
                    Console.WriteLine("Невідома команда. Спробуйте ще раз.");
                    break;
            }

            // Зберігаємо Blockchain після кожної команди меню
            mempool.SaveToFile(mempoolFile);
        }
    }

}
