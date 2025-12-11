import oqs
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.backends import default_backend
from os import urandom

def encrypt_message():
    # --- KEM EXCHANGE ---
    kem_name = 'Kyber512'

    with oqs.KeyEncapsulation(kem_name) as receiver:
        receiver_public_key = receiver.generate_keypair()

        with oqs.KeyEncapsulation(kem_name) as sender:
            ciphertext_kem, shared_secret_sender = sender.encap_secret(receiver_public_key)

        shared_secret_receiver = receiver.decap_secret(ciphertext_kem)

    assert shared_secret_sender == shared_secret_receiver

    # --- Derive AES key ---
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(shared_secret_sender)
    aes_key = digest.finalize()

    # --- Encrypt message ---
    plaintext = input('Enter a secret message to encrypt: ').encode()

    iv = urandom(16)

    padder = padding.PKCS7(128).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

    print('\nPlease give the following information to your recipient:')
    print('AES KEY:', aes_key.hex())
    print('IV:', iv.hex())
    print('CIPHERTEXT:', ciphertext.hex())

def decrypt_message():
    # --- Decrypt using provided values ---
    aes_key_hex = input('Enter AES key (hex): ').strip()
    iv_hex = input('Enter IV (hex): ').strip()
    ciphertext_hex = input('Enter ciphertext (hex): ').strip()

    aes_key = bytes.fromhex(aes_key_hex)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted_padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    decrypted = unpadder.update(decrypted_padded) + unpadder.finalize()

    print('\nDecrypted message:', decrypted.decode())

def main():
    valid_inputs = ['e', 'd']
    user_choice = input('Do you want to (E)ncrypt or (D)ecrypt? ').lower()

    while user_choice not in valid_inputs:
        print('Invalid selection.')
        user_choice = input('Do you want to (E)ncrypt or (D)ecrypt? ').lower()

    if user_choice == 'e':
        encrypt_message()

    elif user_choice == 'd':
        decrypt_message()

if __name__ == '__main__':
    main()