#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * 到期处理（两阶段）
 *   阶段 1：解析到期 → 云端「暂停解析」（不删除）+ 本地 status=paused + 记录 paused_at
 *            网站展示为「已到期暂停」，续费/延长到期时间后自动恢复
 *   阶段 2：暂停满 10 天仍未续费 → 云端删除该解析 + 本地 status=deleted
 *            前缀随之释放，可被再次租用
 *
 * 建议 crontab（每小时第 5 分）：
 *   5 * * * * /usr/bin/php /path/to/site/scripts/cron_expire.php >> /path/to/logs/dns_expire.log 2>&1
 */

const GRACE_DAYS = 10;

$ROOT = dirname(__DIR__);
if (!is_file($ROOT . '/db_config.php')) {
    fwrite(STDERR, "缺少 db_config.php\n");
    exit(1);
}
$cfg = require $ROOT . '/db_config.php';
$DSN = "mysql:host={$cfg['host']};port={$cfg['port']};dbname={$cfg['dbname']};charset=utf8mb4";

function httpCall(string $url, array $opt = []): array {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_TIMEOUT, 30);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_CUSTOMREQUEST, strtoupper($opt['method'] ?? 'GET'));
    if (!empty($opt['headers'])) curl_setopt($ch, CURLOPT_HTTPHEADER, $opt['headers']);
    if (array_key_exists('body', $opt)) curl_setopt($ch, CURLOPT_POSTFIELDS, $opt['body']);
    $body = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);
    if ($err) throw new Exception('网络请求失败：' . $err);
    $json = json_decode((string)$body, true);
    if (!is_array($json)) throw new Exception('返回非 JSON，HTTP ' . $status);
    return $json;
}

function aliyunSigned(array $params, string $ak, string $sk): array {
    $params = array_merge([
        'Format' => 'JSON',
        'Version' => '2015-01-09',
        'AccessKeyId' => $ak,
        'SignatureMethod' => 'HMAC-SHA1',
        'SignatureVersion' => '1.0',
        'SignatureNonce' => bin2hex(random_bytes(8)),
        'Timestamp' => gmdate('Y-m-d\TH:i:s\Z')
    ], $params);
    ksort($params);
    $canonical = http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    $stringToSign = 'GET&%2F&' . rawurlencode($canonical);
    $signature = base64_encode(hash_hmac('sha1', $stringToSign, $sk . '&', true));
    $url = 'https://alidns.aliyuncs.com/?' . $canonical . '&Signature=' . rawurlencode($signature);
    $json = httpCall($url);
    if (isset($json['Code'])) throw new Exception('阿里云错误：' . ($json['Message'] ?? $json['Code']));
    return $json;
}

function tencentSigned(string $sid, string $skey, string $action, array $payload): array {
    $host = 'dnspod.tencentcloudapi.com';
    $service = 'dnspod';
    $version = '2021-03-23';
    $region = 'ap-guangzhou';
    $timestamp = time();
    $date = gmdate('Y-m-d', $timestamp);
    $payloadJson = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '{}';
    $contentType = 'application/json; charset=utf-8';
    $canonicalHeaders = "content-type:$contentType\nhost:$host\nx-tc-action:" . strtolower($action) . "\n";
    $signedHeaders = 'content-type;host;x-tc-action';
    $canonicalRequest = "POST\n/\n\n" . $canonicalHeaders . "\n" . $signedHeaders . "\n" . hash('sha256', $payloadJson);
    $credentialScope = $date . '/' . $service . '/tc3_request';
    $stringToSign = "TC3-HMAC-SHA256\n" . $timestamp . "\n" . $credentialScope . "\n" . hash('sha256', $canonicalRequest);
    $secretDate = hash_hmac('sha256', $date, 'TC3' . $skey, true);
    $secretService = hash_hmac('sha256', $service, $secretDate, true);
    $secretSigning = hash_hmac('sha256', 'tc3_request', $secretService, true);
    $signature = hash_hmac('sha256', $stringToSign, $secretSigning);
    $authorization = 'TC3-HMAC-SHA256 Credential=' . $sid . '/' . $credentialScope . ', SignedHeaders=' . $signedHeaders . ', Signature=' . $signature;
    $json = httpCall('https://' . $host . '/', [
        'method' => 'POST',
        'headers' => [
            'Authorization: ' . $authorization,
            'Content-Type: ' . $contentType,
            'Host: ' . $host,
            'X-TC-Action: ' . $action,
            'X-TC-Region: ' . $region,
            'X-TC-Version: ' . $version,
            'X-TC-Timestamp: ' . $timestamp
        ],
        'body' => $payloadJson
    ]);
    $response = $json['Response'] ?? [];
    if (isset($response['Error'])) {
        throw new Exception('腾讯云错误：' . ($response['Error']['Message'] ?? $response['Error']['Code'] ?? 'unknown'));
    }
    return $response;
}

function platformInfo(array $row): array {
    $platform = (string)($row['platform'] ?? '');
    $ak = trim((string)($row['access_key'] ?? ''));
    $sk = trim((string)($row['secret_key'] ?? ''));
    if ($ak === '' || $sk === '') throw new Exception('平台密钥缺失');
    return [$platform, $ak, $sk, trim((string)($row['domain'] ?? ''))];
}

function dnspodTokenCall(array $row, string $action, array $extra): array {
    [, $ak, $sk, $domainName] = platformInfo($row);
    $json = httpCall('https://dnsapi.cn/' . $action, [
        'method' => 'POST',
        'headers' => ['Content-Type: application/x-www-form-urlencoded', 'User-Agent: DNSDomainSystem/1.0'],
        'body' => http_build_query(array_merge([
            'login_token' => $ak . ',' . $sk,
            'format' => 'json',
            'domain' => $domainName
        ], $extra))
    ]);
    if (!isset($json['status']) || (string)$json['status']['code'] !== '1') {
        throw new Exception('DNSPod 错误：' . ($json['status']['message'] ?? 'unknown'));
    }
    return $json;
}

function setRemoteStatus(array $row, bool $enable): void {
    $recordId = trim((string)($row['platform_record_id'] ?? ''));
    if ($recordId === '') return; // 纯本地记录
    [$platform, $ak, $sk, $domainName] = platformInfo($row);
    if ($platform === 'aliyun') {
        aliyunSigned([
            'Action' => 'UpdateDomainRecordStatus',
            'RecordId' => $recordId,
            'Status' => $enable ? 'Enable' : 'Disable'
        ], $ak, $sk);
        return;
    }
    if ($platform === 'tencent') {
        if (stripos($ak, 'AKID') === 0) {
            tencentSigned($ak, $sk, 'ModifyRecordStatus', [
                'Domain' => $domainName,
                'RecordId' => (int)$recordId,
                'Status' => $enable ? 'ENABLE' : 'DISABLE'
            ]);
            return;
        }
        dnspodTokenCall($row, 'Record.Status', ['record_id' => $recordId, 'status' => $enable ? 'enable' : 'disable']);
        return;
    }
    if (in_array($platform, ['', 'local'], true)) return;
    throw new Exception('不支持的平台：' . $platform);
}

function deleteRemoteRecord(array $row): void {
    $recordId = trim((string)($row['platform_record_id'] ?? ''));
    if ($recordId === '') return;
    [$platform, $ak, $sk, $domainName] = platformInfo($row);
    if ($platform === 'aliyun') {
        aliyunSigned(['Action' => 'DeleteDomainRecord', 'RecordId' => $recordId], $ak, $sk);
        return;
    }
    if ($platform === 'tencent') {
        if (stripos($ak, 'AKID') === 0) {
            tencentSigned($ak, $sk, 'DeleteRecord', ['Domain' => $domainName, 'RecordId' => (int)$recordId]);
            return;
        }
        dnspodTokenCall($row, 'Record.Remove', ['record_id' => $recordId]);
        return;
    }
    if (in_array($platform, ['', 'local'], true)) return;
    throw new Exception('不支持的平台：' . $platform);
}

$pdo = new PDO($DSN, $cfg['user'], $cfg['pass'], [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
]);

// 确保 paused_at 列存在
try {
    $cols = $pdo->query('SHOW COLUMNS FROM records')->fetchAll(PDO::FETCH_COLUMN);
    if (!in_array('paused_at', $cols, true)) {
        $pdo->exec("ALTER TABLE records ADD COLUMN paused_at DATETIME NULL DEFAULT NULL AFTER expires_at");
        echo '[' . date('Y-m-d H:i:s') . "] 已补充 paused_at 列\n";
    }
} catch (Throwable $e) {
    fwrite(STDERR, '结构检查失败：' . $e->getMessage() . "\n");
}

$lockPath = sys_get_temp_dir() . '/dns_expire.lock';
$lockHandle = @fopen($lockPath, 'c');
if (!$lockHandle || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
    echo '[' . date('Y-m-d H:i:s') . "] 已有任务在运行，本次跳过\n";
    exit(0);
}

$selectBase = "SELECT r.id, r.host, r.type, r.value, r.expires_at, r.paused_at, r.platform_record_id,
                      d.domain, d.platform, pa.access_key, pa.secret_key
               FROM records r
               JOIN domains d ON d.id = r.domain_id
               LEFT JOIN platform_accounts pa ON pa.id = d.platform_account_id ";

$sqlExpire = $selectBase . "WHERE r.status = 'enabled' AND r.expires_at IS NOT NULL AND r.expires_at < CURDATE()
               ORDER BY r.expires_at ASC LIMIT 200";
$sqlPurge = $selectBase . "WHERE r.status = 'paused' AND r.paused_at IS NOT NULL
               AND r.paused_at <= DATE_SUB(NOW(), INTERVAL " . GRACE_DAYS . " DAY)
               ORDER BY r.paused_at ASC LIMIT 200";

$logStmt = $pdo->prepare("INSERT INTO logs (admin_id, username, action, target, result, detail, ip, created_at) VALUES (NULL, 'system', ?, ?, ?, ?, 'cron', ?)");
$pauseStmt = $pdo->prepare("UPDATE records SET status = 'paused', paused_at = ?, updated_at = ? WHERE id = ?");
$deleteStmt = $pdo->prepare("UPDATE records SET status = 'deleted', updated_at = ? WHERE id = ?");

/* ---------- 阶段 1：到期 → 云端暂停 ---------- */
$pausedCount = 0;
$expireFail = 0;
$seenExpire = 0;
$rounds = 0;
while ($rounds++ < 20) {
    $rows = $pdo->query($sqlExpire)->fetchAll();
    if (!$rows) break;
    $seenExpire += count($rows);
    echo '[' . date('Y-m-d H:i:s') . "] [到期暂停] 第 {$rounds} 批：" . count($rows) . " 条\n";
    foreach ($rows as $row) {
        $full = $row['host'] . '.' . $row['domain'];
        try {
            setRemoteStatus($row, false);
            $pauseStmt->execute([date('Y-m-d H:i:s'), date('Y-m-d H:i:s'), $row['id']]);
            $pausedCount++;
            $logStmt->execute(['到期暂停解析', $full, 'success', '到期日 ' . $row['expires_at'] . '，云端已暂停解析，进入 ' . GRACE_DAYS . ' 天宽限期', date('Y-m-d H:i:s')]);
            echo "  [PAUSE] {$full} ({$row['type']} {$row['value']}) 到期 {$row['expires_at']}\n";
        } catch (Throwable $e) {
            $expireFail++;
            $pauseStmt->execute([date('Y-m-d H:i:s'), date('Y-m-d H:i:s'), $row['id']]);
            $logStmt->execute(['到期暂停解析', $full, 'failed', '云端暂停失败：' . $e->getMessage() . '（本地已标记暂停，请人工核查）', date('Y-m-d H:i:s')]);
            echo "  [FAIL] {$full} - " . $e->getMessage() . "\n";
        }
    }
    if (count($rows) < 200) break;
}

/* ---------- 阶段 2：暂停满 10 天 → 云端删除 + 本地删除 ---------- */
$purgedCount = 0;
$purgeFail = 0;
$seenPurge = 0;
$rounds = 0;
while ($rounds++ < 20) {
    $rows = $pdo->query($sqlPurge)->fetchAll();
    if (!$rows) break;
    $seenPurge += count($rows);
    echo '[' . date('Y-m-d H:i:s') . "] [超期回收] 第 {$rounds} 批：" . count($rows) . " 条\n";
    foreach ($rows as $row) {
        $full = $row['host'] . '.' . $row['domain'];
        try {
            deleteRemoteRecord($row);
            $deleteStmt->execute([date('Y-m-d H:i:s'), $row['id']]);
            $purgedCount++;
            $logStmt->execute(['超期回收解析', $full, 'success', '暂停已满 ' . GRACE_DAYS . ' 天（' . $row['paused_at'] . ' 起），云端与本地均已删除，前缀已释放', date('Y-m-d H:i:s')]);
            echo "  [DELETE] {$full} 暂停于 {$row['paused_at']}\n";
        } catch (Throwable $e) {
            $purgeFail++;
            $logStmt->execute(['超期回收解析', $full, 'failed', '云端删除失败：' . $e->getMessage() . '（本地保留 paused，下次重试）', date('Y-m-d H:i:s')]);
            echo "  [FAIL] {$full} - " . $e->getMessage() . "\n";
        }
    }
    if (count($rows) < 200) break;
}

flock($lockHandle, LOCK_UN);
fclose($lockHandle);

$stamp = date('Y-m-d H:i:s');
if ($seenExpire === 0 && $seenPurge === 0) {
    echo "[{$stamp}] 无到期或待回收解析\n";
    exit(0);
}
echo "[{$stamp}] 完成：到期暂停 {$seenExpire} 条（成功 {$pausedCount}，失败 {$expireFail}）；"
   . "超期回收 {$seenPurge} 条（成功 {$purgedCount}，失败 {$purgeFail}）\n";
exit(0);
