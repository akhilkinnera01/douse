package eval

import "math"

// ClopperPearsonCI95 returns the exact two-sided 95% Clopper-Pearson binomial
// confidence interval for k successes in n trials, as proportions in [0, 1].
func ClopperPearsonCI95(k, n int) (float64, float64) {
	if n <= 0 || k < 0 || k > n {
		return 0, 0
	}
	const alpha = 0.05
	var low, high float64
	if k == 0 {
		low = 0
	} else {
		low = invRegBeta(alpha/2.0, float64(k), float64(n-k+1))
	}
	if k == n {
		high = 1
	} else {
		high = invRegBeta(1.0-alpha/2.0, float64(k+1), float64(n-k))
	}
	return low, high
}

// WilsonCI95 returns the two-sided 95% Wilson score confidence interval for k
// successes in n trials, as proportions in [0, 1].
func WilsonCI95(k, n int) (float64, float64) {
	if n <= 0 || k < 0 || k > n {
		return 0, 0
	}
	const z = 1.959963984540054
	z2 := z * z
	fn := float64(n)
	phat := float64(k) / fn
	denom := 1.0 + z2/fn
	center := (phat + z2/(2.0*fn)) / denom
	half := (z * math.Sqrt((phat*(1.0-phat)+z2/(4.0*fn))/fn)) / denom
	low := math.Max(0, center-half)
	high := math.Min(1, center+half)
	return low, high
}

// invRegBeta inverts the regularized incomplete beta function I_x(a, b) = p
// using monotonic binary search on [0, 1].
func invRegBeta(p, a, b float64) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	lo, hi := 0.0, 1.0
	for range 80 {
		mid := 0.5 * (lo + hi)
		if regIncompleteBeta(mid, a, b) < p {
			lo = mid
		} else {
			hi = mid
		}
	}
	return 0.5 * (lo + hi)
}

// regIncompleteBeta computes I_x(a, b) using the symmetry relation and Lentz's
// modified continued fraction algorithm.
func regIncompleteBeta(x, a, b float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	lgAB, _ := math.Lgamma(a + b)
	lgA, _ := math.Lgamma(a)
	lgB, _ := math.Lgamma(b)
	bt := math.Exp(lgAB - lgA - lgB + a*math.Log(x) + b*math.Log(1.0-x))
	if x < (a+1.0)/(a+b+2.0) {
		return bt * betacf(x, a, b) / a
	}
	return 1.0 - bt*betacf(1.0-x, b, a)/b
}

func betacf(x, a, b float64) float64 {
	const (
		maxIter = 200
		eps     = 3e-12
		fpMin   = 1e-300
	)
	qab := a + b
	qap := a + 1.0
	qam := a - 1.0
	c := 1.0
	d := 1.0 - qab*x/qap
	if math.Abs(d) < fpMin {
		d = fpMin
	}
	d = 1.0 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		fm := float64(m)
		m2 := 2.0 * fm
		aa := fm * (b - fm) * x / ((qam + m2) * (a + m2))
		d = 1.0 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1.0 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1.0 / d
		h *= d * c

		aa = -(a + fm) * (qab + fm) * x / ((a + m2) * (qap + m2))
		d = 1.0 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1.0 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1.0 / d
		del := d * c
		h *= del
		if math.Abs(del-1.0) < eps {
			break
		}
	}
	return h
}
