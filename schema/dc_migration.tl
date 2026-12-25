// Exact declarations from TDLib commit 48b4c4b1aaa24244f6a1795a39c9d33c2e73b06b, layer 238.
// Multi-DC subset: authorization transfer and DC address options.

auth.exportedAuthorization#b434e2b8 id:long bytes:bytes = auth.ExportedAuthorization;
dcOption#18b7a10d flags:# ipv6:flags.0?true media_only:flags.1?true tcpo_only:flags.2?true cdn:flags.3?true static:flags.4?true this_port_only:flags.5?true id:int ip_address:string port:int secret:flags.10?bytes = DcOption;
nearestDc#8e1a1775 country:string this_dc:int nearest_dc:int = NearestDc;
auth.exportAuthorization#e5bfffcd dc_id:int = auth.ExportedAuthorization;
auth.importAuthorization#a57a7dad id:long bytes:bytes = auth.Authorization;
