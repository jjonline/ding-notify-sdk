<?php
/**
 * 消息AES加解密类
 */

namespace jjonline\DingNotifySdk;

use Exception;

class MsgCrypt
{
    public $key = null;
    public $iv  = null;

    /**
     * @param string $k 钉钉应用配置HTTP推送的 加密aes_key 值，必须是43个字符
     */
    public function __construct(string $k)
    {
        $this->key = base64_decode($k . '=');
        $this->iv  = substr($this->key, 0, 16);
    }

    /**
     * 加密
     * @param string $text      加密明文
     * @param string $receiveId 场景值id，可能是corpId可能是Client ID(AppKey 或 SuiteKey)
     *                          企业自建应用-事件订阅, 使用appKey
     *                          企业自建应用-注册回调地址, 使用corpId
     *                          第三方企业应用, 使用suiteKey
     * @return array 返回长度为2的数组，第一个下标值为true则成功第二个下标志返回加密后的值
     */
    public function encrypt(string $text, string $receiveId): array
    {
        try {
            $text      = $this->getRandomStr() . pack('N', strlen($text)) . $text . $receiveId; // 拼接
            $text      = PKCS7Encoder::encode($text); // 添加PKCS#7填充
            $encrypted = openssl_encrypt(
                $text,
                'AES-256-CBC',
                $this->key,
                OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
                $this->iv
            ); // 加密
            return array(true, base64_encode($encrypted));
        } catch (Exception $e) {
            return array(false, null);
        }
    }

    /**
     * 解密aes密文
     * @param string $encrypted 密文
     * @param string $receiveId 场景值id，可能是corpId可能是Client ID(AppKey 或 SuiteKey)，传值则严格验证对比，不传则仅解密不对比
     *                          企业自建应用-事件订阅, 使用appKey
     *                          企业自建应用-注册回调地址, 使用corpId
     *                          第三方企业应用, 使用suiteKey
     * @return array 返回长度为2的数组，第一个下标值为true则成功第二个下标志返回解密后的值
     */
    public function decrypt(string $encrypted, string $receiveId = ''): array
    {
        try {
            $decrypted = openssl_decrypt(
                base64_decode($encrypted),
                'AES-256-CBC',
                $this->key,
                OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
                $this->iv
            ); // 解密
        } catch (Exception $e) {
            return array(false, null);
        }
        try {
            $result = PKCS7Encoder::decode($decrypted); // 删除PKCS#7填充
            if (strlen($result) < 16) {
                return array(false, null);
            }
            $content        = substr($result, 16, strlen($result));
            $len_list       = unpack('N', substr($content, 0, 4));
            $xml_len        = $len_list[1];
            $xml_content    = substr($content, 4, $xml_len);
            $from_receiveId = substr($content, $xml_len + 4);
        } catch (Exception $e) {
            return array(false, null);
        }

        // 验证场景值：解密如果未传场景值则不需要验证场景值，解密情形下aes能解出来就能保障数据不是伪造的
        if (!empty($receiveId) && $from_receiveId != $receiveId) {
            return array(true, null);
        }

        return array(false, $xml_content);
    }

    /**
     * 生成随机字符串
     * @return string
     */
    private function getRandomStr(): string
    {
        $str     = '';
        $str_pol = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyl';
        $max     = strlen($str_pol) - 1;
        for ($i = 0; $i < 16; $i++) {
            $str .= $str_pol[mt_rand(0, $max)];
        }
        return $str;
    }
}
