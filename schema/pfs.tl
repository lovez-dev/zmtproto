// Exact declarations from TDLib commit 48b4c4b1aaa24244f6a1795a39c9d33c2e73b06b, layer 238.
// PFS subset: temporary-key binding over MTProto v1 (mtproto_api.tl plus telegram_api.tl).

bind_auth_key_inner#75a3f765 nonce:long temp_auth_key_id:long perm_auth_key_id:long temp_session_id:long expires_at:int = BindAuthKeyInner;
p_q_inner_data_temp_dc#56fddf88 pq:string p:string q:string nonce:int128 server_nonce:int128 new_nonce:int256 dc:int expires_in:int = P_Q_inner_data;
auth.bindTempAuthKey#cdd42a05 perm_auth_key_id:long nonce:long expires_at:int encrypted_message:bytes = Bool;
