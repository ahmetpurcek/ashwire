/*
 * demo.h — Ashwire Demo / Vitrin Modu (--demo)
 *
 * Gercek aga, raw soketlere, iptables/tc kurallarina veya kullanicinin
 * ~/.config/ashwire dosyalarina DOKUNMADAN tum sekmeleri (DASHBOARD, ATLAS,
 * WARDEN, SIPHON, SONAR, ARBITER, AEGIS, DOSSIER) tutarli ve canli akan
 * sentetik kurumsal lab verileriyle doldurur.
 */
#ifndef DEMO_H
#define DEMO_H

int  demo_is_active(void);
void demo_set_active(int active);

/* Tum backend motorlarini demo senaryosuyla doldur (init sonrasi, GUI oncesi). */
void demo_init_all(void);

/* GUI izleme listesi, aktif yakalama bayragi ve varsayilan secimleri kur. */
void demo_setup_gui(void);

/* Her karede cagirilir: canli paket akisi, 3D ATLAS nabizlari ve sayaclari besler. */
void demo_tick(double now_sec);

#endif /* DEMO_H */
