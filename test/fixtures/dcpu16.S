# Store the sum and carry in consecutive words at 0x101f and 0x1020.
SET I, 31
SET [I + 0x1000], 0xffe0
ADD [0x1000 + I], 32
SET [I + 0x1001], O
SET PC, POP
