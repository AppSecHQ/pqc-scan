require 'openssl'
require 'digest'

def new_key
  OpenSSL::PKey::RSA.new(2048)
end

def sign(key, data)
  key.sign(OpenSSL::Digest.new('SHA256'), data)
end

def legacy_checksum(data)
  Digest::MD5.hexdigest(data)
end
