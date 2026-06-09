<?php
/**
 * 快速帮助方法封装
 */

namespace jjonline\DingNotifySdk;

class DingNotifyHelper
{
    /**
     * 生成标准响应
     * @param string $appKey  企业自建应用-事件订阅, 使用appKey
     *                        企业自建应用-注册回调地址, 使用corpId
     *                        第三方企业应用, 使用suiteKey
     * @param string $aesKey  钉钉应用配置HTTP推送的 加密aes_key 值，必须是43个字符
     * @param string $token   钉钉应用配置HTTP推送的签名token
     * @return array|false 返回数组直接作为响应使用，返回false则出现了异常
     */
    public static function generateResponse($appKey, $aesKey, $token)
    {
        $msgCrypt  = new MsgCrypt($aesKey);
        $timestamp = time();
        $nonce     = $msgCrypt->getRandomStr();
        list($ok, $encrypt) = $msgCrypt->encrypt('success', $appKey);
        if (!$ok) {
            return false;
        }
        list($ok, $signature) = VerifySignature::sign($token, $timestamp, $nonce, $encrypt);
        if (!$ok) {
            return false;
        }
        return [
            'msg_signature' => $signature,
            'encrypt'       => $encrypt,
            'timeStamp'     => $timestamp,
            'nonce'         => $nonce,
        ];
    }
}
