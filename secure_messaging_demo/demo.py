import oqs
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.backends import default_backend
from os import urandom
import tkinter as tk
from tkinter import messagebox, ttk

def generate_encryption(plaintext_input):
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
    plaintext = plaintext_input.encode()

    iv = urandom(16)

    padder = padding.PKCS7(128).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

    # print('\nPlease give the following information to your recipient:')
    # print('AES KEY:', aes_key.hex())
    # print('IV:', iv.hex())
    # print('CIPHERTEXT:', ciphertext.hex())

    return aes_key.hex(), iv.hex(), ciphertext.hex()

def perform_decryption(aes_key_hex, iv_hex, ciphertext_hex):
    # --- Decrypt using provided values ---
    # aes_key_hex = input('Enter AES key (hex): ').strip()
    # iv_hex = input('Enter IV (hex): ').strip()
    # ciphertext_hex = input('Enter ciphertext (hex): ').strip()

    aes_key = bytes.fromhex(aes_key_hex)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted_padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    decrypted = unpadder.update(decrypted_padded) + unpadder.finalize()

    # print('\nDecrypted message:', decrypted.decode())
    return decrypted.decode()

# def main():
#     valid_inputs = ['e', 'd']
#     user_choice = input('Do you want to (E)ncrypt or (D)ecrypt? ').lower()

#     while user_choice not in valid_inputs:
#         print('Invalid selection.')
#         user_choice = input('Do you want to (E)ncrypt or (D)ecrypt? ').lower()

#     if user_choice == 'e':
#         encrypt_message()

#     elif user_choice == 'd':
#         decrypt_message()

# if __name__ == '__main__':
#     main()
def encrypt_action():
    message = plaintext_entry.get("1.0", tk.END).strip()
    if not message:
        messagebox.showerror("Error", "Please enter a message.")
        return

    aes_key, iv, ciphertext = generate_encryption(message)

    aes_key_output.delete("1.0", tk.END)
    iv_output.delete("1.0", tk.END)
    ciphertext_output.delete("1.0", tk.END)

    aes_key_output.insert(tk.END, aes_key)
    iv_output.insert(tk.END, iv)
    ciphertext_output.insert(tk.END, ciphertext)


def decrypt_action():
    try:
        decrypted = perform_decryption(
            aes_key_input.get("1.0", tk.END).strip(),
            iv_input.get("1.0", tk.END).strip(),
            ciphertext_input.get("1.0", tk.END).strip()
        )

        decrypted_output.delete("1.0", tk.END)
        decrypted_output.insert(tk.END, decrypted)

    except Exception as e:
        messagebox.showerror("Error", "Decryption failed. Check inputs.")


# --- GUI Setup ---
root = tk.Tk()
root.title("Post-Quantum Encryption Demo")
root.geometry("850x750")
root.configure(bg="black")

# --- Style ---
style = ttk.Style()
style.theme_use('clam')
style.configure("TButton", padding=6, background="black", foreground="#00FF00", font=("Courier", 11, "bold"))
style.map("TButton", background=[('active', 'black')], foreground=[('active', '#00FF00')])
style.configure("TLabel", padding=4, background="black", foreground="#00FF00", font=("Courier", 11))
style.configure("TLabelframe", background="black", foreground="#00FF00", font=("Courier", 12, "bold"))
style.configure("TLabelframe.Label", background="black", foreground="#00FF00")

# --- Canvas + Scrollbar setup ---
canvas = tk.Canvas(root, bg="black", highlightthickness=0)
scrollbar = tk.Scrollbar(root, orient="vertical", command=canvas.yview)
canvas.configure(yscrollcommand=scrollbar.set)

scrollbar.pack(side="right", fill="y")
canvas.pack(side="left", fill="both", expand=True)

# This frame will hold all your content
main_frame = ttk.Frame(canvas, padding=20)
canvas.create_window((0, 0), window=main_frame, anchor="nw")

# Make the canvas scrollable
def on_frame_configure(event):
    canvas.configure(scrollregion=canvas.bbox("all"))

main_frame.bind("<Configure>", on_frame_configure)

# --- Header ---
header = ttk.Label(main_frame, text="Post-Quantum Cryptography Demo (Kyber512 + AES)",
                   font=("Courier", 16, "bold"), background="black", foreground="#00FF00")
header.pack(pady=10)

# --- Encryption Section ---
encrypt_frame = ttk.LabelFrame(main_frame, text=" Encryption ", padding=15)
encrypt_frame.pack(fill="x", pady=10)

ttk.Label(encrypt_frame, text="Enter Message").pack(anchor="w")
plaintext_entry = tk.Text(encrypt_frame, height=3, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
plaintext_entry.pack(fill="x", pady=5)

ttk.Button(encrypt_frame, text="Encrypt", command=encrypt_action).pack(pady=5)

ttk.Label(encrypt_frame, text="AES Key").pack(anchor="w")
aes_key_output = tk.Text(encrypt_frame, height=2, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
aes_key_output.pack(fill="x", pady=2)

ttk.Label(encrypt_frame, text="IV").pack(anchor="w")
iv_output = tk.Text(encrypt_frame, height=2, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
iv_output.pack(fill="x", pady=2)

ttk.Label(encrypt_frame, text="Ciphertext").pack(anchor="w")
ciphertext_output = tk.Text(encrypt_frame, height=6, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
ciphertext_output.pack(fill="x", pady=2)

# --- Decryption Section ---
decrypt_frame = ttk.LabelFrame(main_frame, text=" Decryption ", padding=15)
decrypt_frame.pack(fill="x", pady=10)

ttk.Label(decrypt_frame, text="AES Key").pack(anchor="w")
aes_key_input = tk.Text(decrypt_frame, height=2, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
aes_key_input.pack(fill="x", pady=2)

ttk.Label(decrypt_frame, text="IV").pack(anchor="w")
iv_input = tk.Text(decrypt_frame, height=2, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
iv_input.pack(fill="x", pady=2)

ttk.Label(decrypt_frame, text="Ciphertext").pack(anchor="w")
ciphertext_input = tk.Text(decrypt_frame, height=6, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
ciphertext_input.pack(fill="x", pady=2)

ttk.Button(decrypt_frame, text="Decrypt", command=decrypt_action).pack(pady=5)

ttk.Label(decrypt_frame, text="Decrypted Message").pack(anchor="w")
decrypted_output = tk.Text(decrypt_frame, height=4, bg="black", fg="#00FF00", insertbackground="#00FF00", font=("Courier", 11))
decrypted_output.pack(fill="x", pady=2)

root.mainloop()