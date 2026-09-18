<?php

$proxied = require __DIR__ . '/proxy.php';
if ($proxied === true) {
    exit;
}

$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri = rtrim($uri, '/') ?: '/';

// 支持 ?page= 参数作为真实文件入口，无需服务器配置伪静态也可访问
$page = $_GET['page'] ?? '';
if ($page === 'admin') {
    require __DIR__ . '/admin.html';
    exit;
}
if ($page === 'user') {
    require __DIR__ . '/user.html';
    exit;
}
if ($page === 'home') {
    require __DIR__ . '/home.html';
    exit;
}

if (strpos($uri, '/api/') === 0) {
    require __DIR__ . '/api.php';
    exit;
}

if ($uri === '/admin' || strpos($uri, '/admin/') === 0) {
    require __DIR__ . '/admin.html';
    exit;
}

if ($uri === '/' || $uri === '/portal' || $uri === '/home') {
    require __DIR__ . '/home.html';
    exit;
}

require __DIR__ . '/user.html';
