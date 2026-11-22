// Exact declarations from TDLib commit 50fe7f080e249c0d5ce58086d9ba6e0e8de26a90, layer 232.
// PFS subset: temporary-key binding over MTProto v1 (mtproto_api.tl plus telegram_api.tl).

bind_auth_key_inner#75a3f765 nonce:long temp_auth_key_id:long perm_auth_key_id:long temp_session_id:long expires_at:int = BindAuthKeyInner;
p_q_inner_data_temp_dc#56fddf88 pq:string p:string q:string nonce:int128 server_nonce:int128 new_nonce:int256 dc:int expires_in:int = P_Q_inner_data;
auth.bindTempAuthKey#cdd42a05 perm_auth_key_id:long nonce:long expires_at:int encrypted_message:bytes = Bool;
