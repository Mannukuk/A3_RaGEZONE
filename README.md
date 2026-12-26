# A3_RaGEZONE

Python A3 MMORPG server stack (`accountserver.py`, `loginserver.py`, `zoneserver.py`).

## Implemented Features (`zoneserver.py`)

### Shops & Economy
- **Buying from NPCs:** Buy weapons, armor, scrolls, and items from NPC merchants using the game's real shop lists and prices. Gold bars (1Bil, 2Bil, 4Bil) can be bought and sold at the right NPCs with the original fees.
- **Selling to NPCs:** Sell items back for **10% of their buy price** (matching the original server), with exact payouts for unidentified gear (100 wz), quest scrolls (250 wz), and gold bars.
- **Buying HP/MP Potions:** Refills potion storage up to your character's max capacity in one click.
- **Item Appraisal (Identify):** Identify newly bought gear at NPCs for **100 wz**, revealing it and rolling its rarity just like the original game.
- **Cash Shop Button:** Opens cleanly with a `0` balance instead of stalling or erroring.

### Potions, Scrolls & Consumables
- **Drinking Potions:** HP and MP potions restore up to **20% of your max HP/MP per click** from your potion stock and save automatically.
- **Town Portal Scrolls:** Scrolls bought from shops start with **20 uses** (matching the original game). Using one deducts a charge and warps you to a town spot matching your nation or region.
- **Special Consumables:** Full HP/MP candies, +5000 HP/MP items, EXP books, return items, and Larc (G) work and get consumed properly. Unimplemented items like Coupons and Yellow Man are kept safely in your bag instead of disappearing.

### Inventory & Equipment
- **Moving & Dropping Items:** Rearrange or swap items inside your 60-slot bag and drop items to delete them.
- **Equipping & Unequipping Gear:** Move gear between your bag and equipment slots (including direct swaps). Starter items snap into their proper slots even after being identified.
- **Starter Gear & Character Preview:** New characters spawn with starter gear per career, and equipped gear appears on the character select screen.

### NPCs, Travel & Healing
- **NPC Spawning & Dialogs:** NPCs spawn with the correct facing directions and open their dialogs when clicked.
- **Free Town Healer:** Healer NPCs restore your full HP and MP for free.
- **NPC Warp Gate:** Warping between maps works and charges the original fee (`50 × level + 200` wz). Dead respawn requests send you back to the proper town return spot.
- **Shue (Pet) Shop:** Buy Shue eggs for **15,000 wz** into your 5 Shue slots with the original random chance for higher-tier eggs (90% base / 9% mid / 1% high).

### Stability & Persistence
- Background or unimplemented requests (submap entry checks, Shue feeding, mercenary healing, quest dialog requests, and special object NPCs) are handled quietly so logs stay clean and the client does not hang.
- Items, woonz, HP/MP, potion counts, Shue eggs, settings (chat filters & skill tray), and position are saved directly to the database.
